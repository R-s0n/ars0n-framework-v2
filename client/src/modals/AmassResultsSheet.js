import React, { useCallback, useEffect, useMemo, useState } from 'react';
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
import VirtualizedList from '../components/VirtualizedList';
import {
  formatCount,
  formatDuration,
  formatTimestamp,
  matchesQuery,
} from '../utils/formatters';

function copyPlainText(text) {
  if (!text) return;
  if (typeof navigator !== 'undefined' && navigator.clipboard?.writeText) {
    navigator.clipboard.writeText(text).catch(() => {});
  }
}

function downloadTextFile(text, filename) {
  if (!text) return;
  try {
    const blob = new Blob([text], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = filename;
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    URL.revokeObjectURL(url);
  } catch {
    // Ignore download failures in non-browser environments
  }
}

function makeEmptyEndpointState() {
  return { data: [], loaded: false, loading: false, error: null };
}

export function AmassResultsSheet({
  show,
  onHide,
  scopeTarget = '',
  scan = null,
  subdomains = [],
  dnsRecords = [],
  cloudDomains = [],
  initialTab = 'subdomains',
}) {
  const [activeTab, setActiveTab] = useState(initialTab || 'subdomains');
  const [selectedDnsTypes, setSelectedDnsTypes] = useState(new Set());
  const [selectedProviders, setSelectedProviders] = useState(new Set());
  const [rawQuery, setRawQuery] = useState('');
  const [rawCopied, setRawCopied] = useState(false);
  const [tableFooterMeta, setTableFooterMeta] = useState('');

  const [ipsState, setIpsState] = useState(makeEmptyEndpointState);
  const [subnetsState, setSubnetsState] = useState(makeEmptyEndpointState);
  const [asnsState, setAsnsState] = useState(makeEmptyEndpointState);
  const [providersState, setProvidersState] = useState(makeEmptyEndpointState);

  useEffect(() => {
    if (show) {
      setActiveTab(initialTab || 'subdomains');
      setSelectedDnsTypes(new Set());
      setSelectedProviders(new Set());
      setRawQuery('');
    }
  }, [show, initialTab]);

  const fetchEndpoint = useCallback(async (scanId, endpoint, setter) => {
    setter((prev) => ({ ...prev, loading: true, error: null }));
    try {
      const res = await fetch(`/api/amass/${scanId}/${endpoint}`);
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const json = await res.json();
      setter({
        data: Array.isArray(json) ? json : [],
        loaded: true,
        loading: false,
        error: null,
      });
    } catch (err) {
      setter({
        data: [],
        loaded: true,
        loading: false,
        error: err?.message || `Failed to load ${endpoint}`,
      });
    }
  }, []);

  useEffect(() => {
    if (!show || !scan?.scan_id) return;
    const scanId = scan.scan_id;
    Promise.allSettled([
      fetchEndpoint(scanId, 'ip', setIpsState),
      fetchEndpoint(scanId, 'subnet', setSubnetsState),
      fetchEndpoint(scanId, 'asn', setAsnsState),
      fetchEndpoint(scanId, 'sp', setProvidersState),
    ]);
  }, [show, scan?.scan_id, fetchEndpoint]);

  const safeSubdomains = useMemo(
    () =>
      (Array.isArray(subdomains) ? subdomains : [])
        .map((s) => (typeof s === 'string' ? s.trim() : String(s?.subdomain || s?.name || '').trim()))
        .filter(Boolean)
        .map((subdomain, idx) => ({ id: `${subdomain}-${idx}`, subdomain })),
    [subdomains]
  );

  const safeDns = useMemo(
    () =>
      (Array.isArray(dnsRecords) ? dnsRecords : [])
        .filter(Boolean)
        .map((r, idx) => ({
          id: r.id ?? `${r.type || ''}-${r.record || ''}-${idx}`,
          type: r.type || '',
          record: r.record || '',
        })),
    [dnsRecords]
  );

  const safeCloud = useMemo(
    () =>
      (Array.isArray(cloudDomains) ? cloudDomains : [])
        .filter(Boolean)
        .map((d, idx) => ({
          id: d.id ?? `${d.type || ''}-${d.name || ''}-${idx}`,
          name: d.name || d.domain || '',
          type: d.type || '',
        })),
    [cloudDomains]
  );

  const ipRows = useMemo(
    () =>
      ipsState.data
        .map((item, idx) => {
          const ip = typeof item === 'string' ? item : item?.ip_address || item?.ip || '';
          return ip ? { id: `${ip}-${idx}`, ip } : null;
        })
        .filter(Boolean),
    [ipsState.data]
  );

  const rangeRows = useMemo(
    () =>
      subnetsState.data
        .filter(Boolean)
        .map((s, idx) => ({
          id: s.id ?? `${s.cidr || ''}-${idx}`,
          cidr: s.cidr || '',
          raw_data: s.raw_data || '',
        })),
    [subnetsState.data]
  );

  const asnRows = useMemo(
    () =>
      asnsState.data
        .filter(Boolean)
        .map((a, idx) => ({
          id: a.id ?? `${a.number || ''}-${idx}`,
          number: a.number || '',
          raw_data: a.raw_data || '',
        })),
    [asnsState.data]
  );

  const providerRows = useMemo(
    () =>
      providersState.data
        .filter(Boolean)
        .map((p, idx) => ({
          id: p.id ?? `${p.provider || ''}-${idx}`,
          provider: p.provider || '',
          raw_data: p.raw_data || '',
        })),
    [providersState.data]
  );

  const rawLines = useMemo(() => {
    if (typeof scan?.result !== 'string' || !scan.result) return [];
    return scan.result.split(/\r?\n/).filter((line) => line.length > 0);
  }, [scan?.result]);

  const filteredRawLines = useMemo(() => {
    if (!rawQuery.trim()) return rawLines;
    return rawLines.filter((line) => matchesQuery(line, rawQuery));
  }, [rawLines, rawQuery]);

  const hasRawOutput = rawLines.length > 0 || initialTab === 'raw';

  const dnsTypes = useMemo(
    () => Array.from(new Set(safeDns.map((r) => r.type).filter(Boolean))).sort(),
    [safeDns]
  );

  const filteredDns = useMemo(() => {
    if (selectedDnsTypes.size === 0) return safeDns;
    return safeDns.filter((r) => selectedDnsTypes.has(r.type));
  }, [safeDns, selectedDnsTypes]);

  const dnsChips = useMemo(
    () =>
      dnsTypes.map((type) => ({
        key: type,
        label: type,
        count: safeDns.filter((r) => r.type === type).length,
        active: selectedDnsTypes.has(type),
        onClick: () => {
          setSelectedDnsTypes((prev) => {
            const next = new Set(prev);
            if (next.has(type)) next.delete(type);
            else next.add(type);
            return next;
          });
        },
      })),
    [dnsTypes, safeDns, selectedDnsTypes]
  );

  const cloudProviders = useMemo(
    () => Array.from(new Set(safeCloud.map((d) => d.type).filter(Boolean))).sort(),
    [safeCloud]
  );

  const filteredCloud = useMemo(() => {
    if (selectedProviders.size === 0) return safeCloud;
    return safeCloud.filter((d) => selectedProviders.has(d.type));
  }, [safeCloud, selectedProviders]);

  const providerChips = useMemo(
    () =>
      cloudProviders.map((provider) => ({
        key: provider,
        label: provider,
        count: safeCloud.filter((d) => d.type === provider).length,
        active: selectedProviders.has(provider),
        onClick: () => {
          setSelectedProviders((prev) => {
            const next = new Set(prev);
            if (next.has(provider)) next.delete(provider);
            else next.add(provider);
            return next;
          });
        },
      })),
    [cloudProviders, safeCloud, selectedProviders]
  );

  const tabs = useMemo(() => {
    const list = [
      { key: 'subdomains', label: 'Subdomains', count: safeSubdomains.length },
      { key: 'ips', label: 'IP addresses', count: ipsState.loaded ? ipRows.length : '-' },
      { key: 'dns', label: 'DNS records', count: safeDns.length },
      { key: 'cloud', label: 'Cloud domains', count: safeCloud.length },
      { key: 'ranges', label: 'Network ranges', count: subnetsState.loaded ? rangeRows.length : '-' },
      { key: 'asns', label: 'ASNs', count: asnsState.loaded ? asnRows.length : '-' },
      { key: 'providers', label: 'Service providers', count: providersState.loaded ? providerRows.length : '-' },
    ];
    if (hasRawOutput) {
      list.push({ key: 'raw', label: 'Raw output' });
    }
    return list;
  }, [
    safeSubdomains.length,
    ipsState.loaded,
    ipRows.length,
    safeDns.length,
    safeCloud.length,
    subnetsState.loaded,
    rangeRows.length,
    asnsState.loaded,
    asnRows.length,
    providersState.loaded,
    providerRows.length,
    hasRawOutput,
  ]);

  const subdomainCols = useMemo(
    () => [{ key: 'subdomain', label: 'Subdomain', type: 'host' }],
    []
  );

  const ipCols = useMemo(
    () => [{ key: 'ip', label: 'IP address', type: 'ip' }],
    []
  );

  const dnsCols = useMemo(
    () => [
      { key: 'type', label: 'Type', type: 'tags', width: '110px' },
      { key: 'record', label: 'Record', type: 'text', mono: true, wrap: true },
    ],
    []
  );

  const cloudCols = useMemo(
    () => [
      { key: 'name', label: 'Domain', type: 'host' },
      { key: 'type', label: 'Provider', type: 'tags', width: '120px' },
    ],
    []
  );

  const rangeCols = useMemo(
    () => [{ key: 'cidr', label: 'CIDR block', type: 'cidr' }],
    []
  );

  const asnCols = useMemo(
    () => [{ key: 'number', label: 'ASN', type: 'text', mono: true }],
    []
  );

  const providerCols = useMemo(
    () => [{ key: 'provider', label: 'Provider', type: 'text' }],
    []
  );

  const makeRawCopyActions = useCallback(
    (primaryAccessor) =>
      standardRowActions({
        copy: primaryAccessor,
        extra: (row) =>
          row.raw_data
            ? [
                {
                  key: 'copy-raw',
                  label: 'Copy raw data',
                  icon: 'bi-code-square',
                  copyText: row.raw_data,
                },
              ]
            : [],
      }),
    []
  );

  const leadParts = [];
  if (scopeTarget) leadParts.push(scopeTarget);
  leadParts.push('Active enumeration');
  if (scan?.created_at) leadParts.push(`started ${formatTimestamp(scan.created_at)}`);
  const lead = leadParts.join(' \u00b7 ');

  const effectiveFooterMeta =
    activeTab === 'raw'
      ? `${formatCount(filteredRawLines.length)} ${filteredRawLines.length === 1 ? 'line' : 'lines'}`
      : tableFooterMeta;

  const handleCopyRaw = () => {
    copyPlainText(filteredRawLines.join('\n'));
    setRawCopied(true);
    setTimeout(() => setRawCopied(false), 1800);
  };

  const handleDownloadRaw = () => {
    downloadTextFile(filteredRawLines.join('\n'), 'amass-raw-output.txt');
  };

  return (
    <AppModal
      show={show}
      onHide={onHide}
      title="Amass Enum results"
      lead={lead}
      badge={scan ? <StatusPill status={scan.status} /> : null}
      size="lg"
      surface="sheet"
      showDefaultClose
      footerMeta={effectiveFooterMeta}
      tabs={
        <Tabs
          tabs={tabs}
          active={activeTab}
          onChange={setActiveTab}
          overflowAfter={5}
          pinnedLast={hasRawOutput ? 'raw' : null}
          ariaLabel="Amass Enum result views"
        />
      }
    >
      <OlderRunNote run={scan} />
      {scan && (
        <div className="af-metric-grid mb-3">
          <div className="af-metric-cell">
            <div className="af-metric-val">
              <StatusPill status={scan.status} />
            </div>
            <div className="af-metric-label">Status</div>
          </div>
          <div className="af-metric-cell">
            <div className={`af-metric-val ${safeSubdomains.length > 0 ? '' : 'is-zero'}`}>
              {formatCount(safeSubdomains.length)}
            </div>
            <div className="af-metric-label">Subdomains</div>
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
      )}

      {activeTab === 'subdomains' && (
        <DataTable
          tableId="amass-subdomains"
          noun={{ one: 'subdomain', many: 'subdomains' }}
          columns={subdomainCols}
          rows={safeSubdomains}
          rowKey={(r) => r.id}
          filter={{ preset: 'simple', placeholder: 'Filter subdomains... (-term to exclude)' }}
          rowActions={standardRowActions({ copy: (r) => r.subdomain })}
          copyAccessor={(r) => r.subdomain}
          exportFilename="amass-subdomains"
          initialSort={{ key: 'subdomain', dir: 'asc' }}
          onFooterMetaChange={setTableFooterMeta}
          empty={{
            title: 'No subdomains yet',
            description: 'Run an Amass Enum scan to populate discovered subdomains.',
          }}
        />
      )}

      {activeTab === 'ips' && (
        <DataTable
          tableId="amass-ips"
          noun={{ one: 'IP address', many: 'IP addresses' }}
          columns={ipCols}
          rows={ipRows}
          rowKey={(r) => r.id}
          status={ipsState.loading ? 'loading' : ipsState.error ? 'error' : 'ready'}
          error={ipsState.error}
          onRetry={scan?.scan_id ? () => fetchEndpoint(scan.scan_id, 'ip', setIpsState) : null}
          filter={{ preset: 'simple', placeholder: 'Filter IP addresses... (-term to exclude)' }}
          rowActions={standardRowActions({ copy: (r) => r.ip })}
          copyAccessor={(r) => r.ip}
          exportFilename="amass-ips"
          initialSort={{ key: 'ip', dir: 'asc' }}
          onFooterMetaChange={setTableFooterMeta}
          empty={{
            title: 'No IP addresses yet',
            description: 'Run an Amass Enum scan to collect resolved IP addresses.',
          }}
        />
      )}

      {activeTab === 'dns' && (
        <DataTable
          tableId="amass-dns-records"
          noun={{ one: 'DNS record', many: 'DNS records' }}
          columns={dnsCols}
          rows={filteredDns}
          rowKey={(r) => r.id}
          filter={{
            preset: 'faceted',
            placeholder: 'Filter DNS records... (-term to exclude)',
            chips: dnsChips,
          }}
          hasExternalFilters={selectedDnsTypes.size > 0}
          onClearExternalFilters={() => setSelectedDnsTypes(new Set())}
          rowActions={standardRowActions({ copy: (r) => r.record })}
          copyAccessor={(r) => r.record}
          exportFilename="amass-dns-records"
          initialSort={{ key: 'type', dir: 'asc' }}
          onFooterMetaChange={setTableFooterMeta}
          empty={{
            title: 'No DNS records yet',
            description: 'Run an Amass Enum scan to collect DNS records for this target.',
          }}
        />
      )}

      {activeTab === 'cloud' && (
        <DataTable
          tableId="amass-cloud-domains"
          noun={{ one: 'cloud domain', many: 'cloud domains' }}
          columns={cloudCols}
          rows={filteredCloud}
          rowKey={(r) => r.id}
          filter={{
            preset: 'faceted',
            placeholder: 'Filter cloud domains... (-term to exclude)',
            chips: providerChips,
          }}
          hasExternalFilters={selectedProviders.size > 0}
          onClearExternalFilters={() => setSelectedProviders(new Set())}
          rowActions={standardRowActions({ copy: (r) => r.name })}
          copyAccessor={(r) => r.name}
          exportFilename="amass-cloud-domains"
          initialSort={{ key: 'name', dir: 'asc' }}
          onFooterMetaChange={setTableFooterMeta}
          empty={{
            title: 'No cloud domains yet',
            description: 'Run an Amass Enum scan to identify cloud-hosted subdomains.',
          }}
        />
      )}

      {activeTab === 'ranges' && (
        <DataTable
          tableId="amass-ranges"
          noun={{ one: 'network range', many: 'network ranges' }}
          columns={rangeCols}
          rows={rangeRows}
          rowKey={(r) => r.id}
          status={subnetsState.loading ? 'loading' : subnetsState.error ? 'error' : 'ready'}
          error={subnetsState.error}
          onRetry={scan?.scan_id ? () => fetchEndpoint(scan.scan_id, 'subnet', setSubnetsState) : null}
          filter={{ preset: 'simple', placeholder: 'Filter network ranges... (-term to exclude)' }}
          rowActions={makeRawCopyActions((r) => r.cidr)}
          copyAccessor={(r) => r.cidr}
          exportFilename="amass-network-ranges"
          initialSort={{ key: 'cidr', dir: 'asc' }}
          onFooterMetaChange={setTableFooterMeta}
          empty={{
            title: 'No network ranges yet',
            description: 'Run an Amass Enum scan to map announced netblocks.',
          }}
        />
      )}

      {activeTab === 'asns' && (
        <DataTable
          tableId="amass-asns"
          noun={{ one: 'ASN', many: 'ASNs' }}
          columns={asnCols}
          rows={asnRows}
          rowKey={(r) => r.id}
          status={asnsState.loading ? 'loading' : asnsState.error ? 'error' : 'ready'}
          error={asnsState.error}
          onRetry={scan?.scan_id ? () => fetchEndpoint(scan.scan_id, 'asn', setAsnsState) : null}
          filter={{ preset: 'simple', placeholder: 'Filter ASNs... (-term to exclude)' }}
          rowActions={makeRawCopyActions((r) => r.number)}
          copyAccessor={(r) => r.number}
          exportFilename="amass-asns"
          initialSort={{ key: 'number', dir: 'asc' }}
          onFooterMetaChange={setTableFooterMeta}
          empty={{
            title: 'No ASNs yet',
            description: 'Run an Amass Enum scan to collect autonomous system numbers.',
          }}
        />
      )}

      {activeTab === 'providers' && (
        <DataTable
          tableId="amass-providers"
          noun={{ one: 'service provider', many: 'service providers' }}
          columns={providerCols}
          rows={providerRows}
          rowKey={(r) => r.id}
          status={providersState.loading ? 'loading' : providersState.error ? 'error' : 'ready'}
          error={providersState.error}
          onRetry={scan?.scan_id ? () => fetchEndpoint(scan.scan_id, 'sp', setProvidersState) : null}
          filter={{ preset: 'simple', placeholder: 'Filter service providers... (-term to exclude)' }}
          rowActions={makeRawCopyActions((r) => r.provider)}
          copyAccessor={(r) => r.provider}
          exportFilename="amass-service-providers"
          initialSort={{ key: 'provider', dir: 'asc' }}
          onFooterMetaChange={setTableFooterMeta}
          empty={{
            title: 'No service providers yet',
            description: 'Run an Amass Enum scan to discover hosting organizations.',
          }}
        />
      )}

      {activeTab === 'raw' && (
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
              <>
                <Button
                  tier="secondary"
                  size="sm"
                  disabled={filteredRawLines.length === 0}
                  onClick={handleCopyRaw}
                >
                  {rawCopied ? 'Copied' : 'Copy all'}
                </Button>
                <Button
                  tier="secondary"
                  size="sm"
                  disabled={filteredRawLines.length === 0}
                  onClick={handleDownloadRaw}
                >
                  Download .txt
                </Button>
              </>
            }
          />
          {filteredRawLines.length === 0 ? (
            <div className="af-well af-mono">
              {rawLines.length === 0
                ? 'No raw output recorded for this run.'
                : 'No lines match this filter.'}
            </div>
          ) : filteredRawLines.length > 500 ? (
            <div className="af-well af-mono">
              <VirtualizedList
                items={filteredRawLines}
                estimatedItemSize={22}
                height="52vh"
                renderItem={(line, idx) => (
                  <div key={idx} className="af-raw-line">
                    {line}
                  </div>
                )}
              />
            </div>
          ) : (
            <div className="af-well af-mono" style={{ maxHeight: '52vh', overflow: 'auto' }}>
              {filteredRawLines.map((line, idx) => (
                <div key={idx} className="af-raw-line">
                  {line}
                </div>
              ))}
            </div>
          )}
        </div>
      )}
    </AppModal>
  );
}

export default AmassResultsSheet;
