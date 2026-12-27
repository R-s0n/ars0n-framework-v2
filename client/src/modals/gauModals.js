import React, { useMemo, useState } from 'react';
import {
  AppModal,
  Callout,
  DataTable,
  OlderRunNote,
  StatusPill,
  Tabs,
  standardRowActions,
} from '../components/ui';
import { formatTimestamp } from '../utils/formatters';

export const GauResultsModal = ({
  showGauResultsModal,
  handleCloseGauResultsModal,
  gauResults,
}) => {
  const [activeTab, setActiveTab] = useState('subdomains');
  const [footerMeta, setFooterMeta] = useState('');

  const parsedResults = useMemo(() => {
    if (!gauResults?.result) return [];
    try {
      return gauResults.result
        .split('\n')
        .filter((line) => line.trim())
        .map((line, idx) => {
          try {
            return { id: `raw-${idx}`, ...JSON.parse(line) };
          } catch (jsonError) {
            if (line.trim().startsWith('http')) {
              return {
                id: `raw-${idx}`,
                url: line.trim(),
                method: 'GET',
                status_code: null,
                source: 'GAU',
              };
            }
            throw jsonError;
          }
        });
    } catch (error) {
      console.error('Error parsing GAU results:', error);
      return [];
    }
  }, [gauResults]);

  const subdomainRows = useMemo(() => {
    const subdomainSet = new Set();
    parsedResults.forEach((result) => {
      try {
        const url = new URL(result.url);
        subdomainSet.add(url.hostname);
      } catch {
        // Ignore malformed URL entries
      }
    });
    return Array.from(subdomainSet)
      .sort()
      .map((subdomain, idx) => ({ id: `${subdomain}-${idx}`, subdomain }));
  }, [parsedResults]);

  const endpointRows = useMemo(() => {
    const endpointMap = new Map();
    parsedResults.forEach((result) => {
      try {
        const url = new URL(result.url);
        const key = `${url.pathname}${url.search}`;
        if (!endpointMap.has(key)) {
          endpointMap.set(key, {
            id: key,
            path: url.pathname,
            query: url.search || '',
            methods: new Set([result.method].filter(Boolean)),
            statusCodes: new Set(
              [result.status_code].filter((v) => v !== undefined && v !== null && v !== '')
            ),
            sources: new Set([result.source].filter(Boolean)),
          });
        } else {
          const entry = endpointMap.get(key);
          if (result.method) entry.methods.add(result.method);
          if (result.status_code !== undefined && result.status_code !== null && result.status_code !== '') {
            entry.statusCodes.add(result.status_code);
          }
          if (result.source) entry.sources.add(result.source);
        }
      } catch {
        // Ignore malformed URL entries
      }
    });
    return Array.from(endpointMap.values()).map((entry) => ({
      id: entry.id,
      path: entry.path,
      query: entry.query,
      methods: Array.from(entry.methods).join(', '),
      statusCodes: Array.from(entry.statusCodes).join(', '),
      sources: Array.from(entry.sources).join(', '),
    }));
  }, [parsedResults]);

  const subdomainCols = useMemo(
    () => [{ key: 'subdomain', label: 'Subdomain', type: 'host' }],
    []
  );

  const endpointCols = useMemo(
    () => [
      { key: 'path', label: 'Path', type: 'text', mono: true, wrap: true },
      { key: 'query', label: 'Query parameters', type: 'text', mono: true },
      { key: 'methods', label: 'Methods', type: 'text', mono: true, width: '110px' },
      { key: 'statusCodes', label: 'Status codes', type: 'text', mono: true, width: '125px' },
      { key: 'sources', label: 'Sources', type: 'text', width: '140px' },
    ],
    []
  );

  const rawCols = useMemo(
    () => [
      { key: 'url', label: 'URL', type: 'url', wrap: true },
      { key: 'method', label: 'Method', type: 'text', mono: true, width: '100px' },
      { key: 'status_code', label: 'Status', type: 'status-code', width: '100px' },
      { key: 'source', label: 'Source', type: 'text', width: '140px' },
    ],
    []
  );

  const tabs = useMemo(
    () => [
      { key: 'subdomains', label: 'Subdomains', count: subdomainRows.length },
      { key: 'endpoints', label: 'Endpoints', count: endpointRows.length },
      { key: 'raw', label: 'Raw URLs', count: parsedResults.length },
    ],
    [subdomainRows.length, endpointRows.length, parsedResults.length]
  );

  const leadParts = ['Subdomain scraping'];
  if (gauResults?.created_at) {
    leadParts.push(`started ${formatTimestamp(gauResults.created_at)}`);
  }

  return (
    <AppModal
      show={showGauResultsModal}
      onHide={handleCloseGauResultsModal}
      title="GAU results"
      lead={leadParts.join(' \u00b7 ')}
      badge={gauResults ? <StatusPill status={gauResults.status} /> : null}
      size="lg"
      surface="sheet"
      showDefaultClose
      footerMeta={footerMeta}
      tabs={
        <Tabs
          tabs={tabs}
          active={activeTab}
          onChange={setActiveTab}
          ariaLabel="GAU result views"
        />
      }
    >
      <OlderRunNote run={gauResults} />
      {gauResults?.status === 'processing' && (
        <Callout tone="info" title="Processing large result set" className="mb-3">
          GAU found over 1,000 URLs and is reducing the dataset to one URL per unique subdomain.
          Results will appear when processing finishes.
        </Callout>
      )}

      {activeTab === 'subdomains' && (
        <DataTable
          tableId="gau-subdomains"
          noun={{ one: 'subdomain', many: 'subdomains' }}
          columns={subdomainCols}
          rows={subdomainRows}
          rowKey={(r) => r.id}
          filter={{ preset: 'simple', placeholder: 'Filter subdomains... (-term to exclude)' }}
          rowActions={standardRowActions({ copy: (r) => r.subdomain })}
          copyAccessor={(r) => r.subdomain}
          exportFilename="gau-subdomains"
          initialSort={{ key: 'subdomain', dir: 'asc' }}
          onFooterMetaChange={setFooterMeta}
          empty={{
            title: 'No subdomains yet',
            description: 'Run GAU to collect archived URLs and extract subdomains.',
          }}
        />
      )}

      {activeTab === 'endpoints' && (
        <DataTable
          tableId="gau-endpoints"
          noun={{ one: 'endpoint', many: 'endpoints' }}
          columns={endpointCols}
          rows={endpointRows}
          rowKey={(r) => r.id}
          filter={{ preset: 'simple', placeholder: 'Filter paths, parameters, or sources... (-term to exclude)' }}
          rowActions={standardRowActions({
            copy: (r) => (r.query ? `${r.path}${r.query}` : r.path),
          })}
          copyAccessor={(r) => (r.query ? `${r.path}${r.query}` : r.path)}
          exportFilename="gau-endpoints"
          initialSort={{ key: 'path', dir: 'asc' }}
          onFooterMetaChange={setFooterMeta}
          empty={{
            title: 'No endpoints yet',
            description: 'Run GAU to discover historical endpoints.',
          }}
        />
      )}

      {activeTab === 'raw' && (
        <DataTable
          tableId="gau-raw-urls"
          noun={{ one: 'URL', many: 'URLs' }}
          columns={rawCols}
          rows={parsedResults}
          rowKey={(r) => r.id}
          filter={{ preset: 'simple', placeholder: 'Filter URLs, methods, or sources... (-term to exclude)' }}
          rowActions={standardRowActions({
            copy: (r) => r.url,
            url: (r) => r.url,
          })}
          copyAccessor={(r) => r.url}
          exportFilename="gau-raw-urls"
          initialSort={{ key: 'url', dir: 'asc' }}
          onFooterMetaChange={setFooterMeta}
          empty={{
            title: 'No raw URLs yet',
            description: 'Run GAU to collect raw URLs from web archives.',
          }}
        />
      )}
    </AppModal>
  );
};
