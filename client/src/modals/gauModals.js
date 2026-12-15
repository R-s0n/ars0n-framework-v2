import { useMemo } from 'react';
import { Nav, Tab, Alert } from 'react-bootstrap';
import { AppModal, DataTable, HttpStatusCode } from '../components/ui';
import { formatCount, formatEmpty } from '../utils/formatters';

export const GauResultsModal = ({
  showGauResultsModal,
  handleCloseGauResultsModal,
  gauResults,
}) => {
  const parsedResults = useMemo(() => {
    if (!gauResults?.result) return [];
    try {
      return gauResults.result
        .split('\n')
        .filter((line) => line.trim())
        .map((line, idx) => {
          try {
            return { id: idx + 1, ...JSON.parse(line) };
          } catch (jsonError) {
            if (line.trim().startsWith('http')) {
              return {
                id: idx + 1,
                url: line.trim(),
                method: 'GET',
                status_code: '-',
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
      .map((subdomain, idx) => ({ id: idx + 1, subdomain }));
  }, [parsedResults]);

  const endpointRows = useMemo(() => {
    const endpointMap = new Map();
    parsedResults.forEach((result) => {
      try {
        const url = new URL(result.url);
        const key = `${url.pathname}${url.search}`;
        if (!endpointMap.has(key)) {
          endpointMap.set(key, {
            id: endpointMap.size + 1,
            path: url.pathname,
            query: url.search || '-',
            methods: new Set([result.method].filter(Boolean)),
            statusCodes: new Set([result.status_code].filter((v) => v !== undefined && v !== null && v !== '')),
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
      methods: Array.from(entry.methods).join(', ') || '-',
      statusCodes: Array.from(entry.statusCodes).join(', ') || '-',
      sources: Array.from(entry.sources).join(', ') || '-',
    }));
  }, [parsedResults]);

  const subdomainCols = useMemo(() => [
    { key: 'id', label: '#', sortable: true, width: '68px', cellClassName: 'af-mono text-secondary' },
    { key: 'subdomain', label: 'Subdomain', sortable: true, cellClassName: 'af-mono' },
  ], []);

  const endpointCols = useMemo(() => [
    { key: 'path', label: 'Path', sortable: true, cellClassName: 'af-mono text-break' },
    { key: 'query', label: 'Query Parameters', sortable: true, cellClassName: 'af-mono text-secondary text-break' },
    { key: 'methods', label: 'Methods', sortable: true, width: '110px', cellClassName: 'af-mono' },
    { key: 'statusCodes', label: 'Status Codes', sortable: true, width: '125px', cellClassName: 'af-mono' },
    { key: 'sources', label: 'Sources', sortable: true, width: '140px' },
  ], []);

  const rawCols = useMemo(() => [
    {
      key: 'url',
      label: 'URL',
      sortable: true,
      cellClassName: 'af-mono text-break',
      render: (row) => (
        <a href={row.url} target="_blank" rel="noopener noreferrer" className="text-decoration-none">
          {row.url}
        </a>
      ),
    },
    { key: 'method', label: 'Method', sortable: true, width: '100px', accessor: (r) => formatEmpty(r.method), cellClassName: 'af-mono' },
    {
      key: 'status_code',
      label: 'Status',
      sortable: true,
      width: '100px',
      accessor: (r) => formatEmpty(r.status_code),
      render: (row) => (Number.isFinite(Number(row.status_code)) ? <HttpStatusCode code={row.status_code} /> : <span className="text-secondary">-</span>),
    },
    { key: 'source', label: 'Source', sortable: true, width: '140px', accessor: (r) => formatEmpty(r.source) },
  ], []);

  return (
    <AppModal
      show={showGauResultsModal}
      onHide={handleCloseGauResultsModal}
      title="GAU Results"
      badge={<span className="af-tag af-num">{formatCount(subdomainRows.length)} subdomains</span>}
      size="xl"
      showDefaultClose
    >
      {gauResults?.status === 'processing' && (
        <Alert variant="info" className="mb-3">
          <Alert.Heading className="fs-6">Processing Large Result Set</Alert.Heading>
          <p className="mb-1 small">
            GAU has found over 1,000 URLs and is currently processing them to reduce the dataset.
            Results will be available once processing is complete.
          </p>
          <p className="mb-0 small">
            The system automatically filters results to show one URL per unique subdomain to keep large sets manageable.
          </p>
        </Alert>
      )}

      <Tab.Container defaultActiveKey="subdomains">
        <Nav variant="tabs" className="mb-3">
          <Nav.Item>
            <Nav.Link eventKey="subdomains">Subdomains ({formatCount(subdomainRows.length)})</Nav.Link>
          </Nav.Item>
          <Nav.Item>
            <Nav.Link eventKey="endpoints">Endpoints ({formatCount(endpointRows.length)})</Nav.Link>
          </Nav.Item>
          <Nav.Item>
            <Nav.Link eventKey="raw">Raw URLs ({formatCount(parsedResults.length)})</Nav.Link>
          </Nav.Item>
        </Nav>

        <Tab.Content>
          <Tab.Pane eventKey="subdomains">
            <DataTable
              columns={subdomainCols}
              rows={subdomainRows}
              searchable
              searchPlaceholder="Filter subdomains... (use -term to exclude)"
              copyable
              copyAccessor={(r) => r.subdomain}
              exportable
              exportFilename="gau-subdomains.csv"
              initialSort={{ key: 'subdomain', dir: 'asc' }}
              emptyTitle="No subdomains found"
            />
          </Tab.Pane>

          <Tab.Pane eventKey="endpoints">
            <DataTable
              columns={endpointCols}
              rows={endpointRows}
              searchable
              searchPlaceholder="Filter paths, params, or sources... (use -term to exclude)"
              copyable
              copyAccessor={(r) => (r.query && r.query !== '-' ? `${r.path}${r.query}` : r.path)}
              exportable
              exportFilename="gau-endpoints.csv"
              initialSort={{ key: 'path', dir: 'asc' }}
              emptyTitle="No endpoints found"
            />
          </Tab.Pane>

          <Tab.Pane eventKey="raw">
            <DataTable
              columns={rawCols}
              rows={parsedResults}
              searchable
              searchPlaceholder="Filter URLs, methods, or sources... (use -term to exclude)"
              copyable
              copyAccessor={(r) => r.url}
              exportable
              exportFilename="gau-raw-urls.csv"
              initialSort={{ key: 'url', dir: 'asc' }}
              emptyTitle="No raw URLs found"
            />
          </Tab.Pane>
        </Tab.Content>
      </Tab.Container>
    </AppModal>
  );
};
