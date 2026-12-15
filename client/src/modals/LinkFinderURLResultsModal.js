import { useState, useEffect, useMemo } from 'react';
import { Button, Table, Badge, Form, InputGroup, Tabs, Tab, Accordion } from 'react-bootstrap';
import { AppModal, FilterBar, StatusPill, HttpStatusCode, LoadingState, EmptyState, ErrorBanner } from '../components/ui';
import { compareValues, formatCount, formatDuration, downloadCsv } from '../utils/formatters';

const SORT_OPTIONS = [
  { value: 'url:asc', label: 'Sort: URL (A-Z)' },
  { value: 'url:desc', label: 'Sort: URL (Z-A)' },
  { value: 'status:asc', label: 'Sort: Status (Low-High)' },
  { value: 'status:desc', label: 'Sort: Status (High-Low)' },
  { value: 'params:desc', label: 'Sort: Most Parameters' },
];

export const LinkFinderURLResultsModal = ({
  show,
  handleClose,
  activeTarget,
  mostRecentLinkFinderURLScan,
}) => {
  const [directEndpoints, setDirectEndpoints] = useState([]);
  const [adjacentEndpoints, setAdjacentEndpoints] = useState([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState(null);

  const [searchFilters, setSearchFilters] = useState([{ searchTerm: '', isNegative: false }]);
  const [sortBy, setSortBy] = useState('url:asc');
  const [activeTab, setActiveTab] = useState('direct');
  const [copied, setCopied] = useState(false);

  useEffect(() => {
    if (show && activeTarget) {
      parseResults();
    }
  }, [show, activeTarget]);

  const parseResults = async () => {
    setLoading(true);
    setError(null);
    try {
      const response = await fetch(`/api/tool-endpoints/${activeTarget.id}/linkfinder`);
      if (!response.ok) {
        throw new Error(`Failed to fetch endpoints: ${response.status} ${response.statusText}`);
      }
      const endpoints = await response.json();
      if (!Array.isArray(endpoints)) {
        throw new Error('Invalid response format: expected array of endpoints');
      }
      setDirectEndpoints(endpoints.filter((ep) => ep.is_direct));
      setAdjacentEndpoints(endpoints.filter((ep) => !ep.is_direct));
    } catch (err) {
      console.error('Error parsing LinkFinder results:', err);
      setError(err.message || 'Failed to parse scan results');
    } finally {
      setLoading(false);
    }
  };

  const getFilteredAndSorted = (endpoints) => {
    const activeFilters = searchFilters.filter((f) => f.searchTerm.trim() !== '');
    const filtered = activeFilters.length === 0
      ? endpoints
      : endpoints.filter((item) =>
        activeFilters.every((filter) => {
          const term = filter.searchTerm.toLowerCase();
          const hit =
            (item.url && item.url.toLowerCase().includes(term)) ||
            (item.domain && item.domain.toLowerCase().includes(term)) ||
            (item.path && item.path.toLowerCase().includes(term)) ||
            (item.normalized_path && item.normalized_path.toLowerCase().includes(term));
          return filter.isNegative ? !hit : hit;
        })
      );

    const [field, dir] = sortBy.split(':');
    const mult = dir === 'desc' ? -1 : 1;
    return [...filtered].sort((a, b) => {
      if (field === 'status') return compareValues(a.status_code ?? 9999, b.status_code ?? 9999) * mult;
      if (field === 'params') return compareValues(a.parameters?.length || 0, b.parameters?.length || 0) * mult;
      return compareValues(a.url || '', b.url || '') * mult;
    });
  };

  const addSearchFilter = () => setSearchFilters([...searchFilters, { searchTerm: '', isNegative: false }]);
  const removeSearchFilter = (idx) => {
    if (searchFilters.length > 1) setSearchFilters(searchFilters.filter((_, i) => i !== idx));
  };
  const updateSearchFilter = (idx, field, value) => {
    const next = [...searchFilters];
    next[idx] = { ...next[idx], [field]: value };
    setSearchFilters(next);
  };
  const clearFilters = () => setSearchFilters([{ searchTerm: '', isNegative: false }]);

  const hasActiveFilters = searchFilters.some((f) => f.searchTerm.trim() !== '');
  const currentList = activeTab === 'direct' ? directEndpoints : adjacentEndpoints;
  const visibleCurrent = useMemo(() => getFilteredAndSorted(currentList), [currentList, searchFilters, sortBy]);

  const handleCopyFiltered = async () => {
    const text = visibleCurrent.map((ep) => ep.url).filter(Boolean).join('\n');
    if (!text) return;
    try {
      await navigator.clipboard.writeText(text);
      setCopied(true);
      setTimeout(() => setCopied(false), 1800);
    } catch {
      // Ignore clipboard failures
    }
  };

  const handleExportCsv = () => {
    downloadCsv(
      [
        { key: 'url', label: 'URL' },
        { key: 'domain', label: 'Domain' },
        { key: 'path', label: 'Path' },
        { key: 'status_code', label: 'Status' },
        { key: 'params', label: 'Parameters', accessor: (r) => (r.parameters || []).map((p) => p.name).join('; ') },
      ],
      visibleCurrent,
      `linkfinder-${activeTab}-endpoints.csv`
    );
  };

  const renderEndpoints = (endpoints) => {
    if (endpoints.length === 0) {
      return <EmptyState icon="bi-code-slash" title="No Endpoints Found" />;
    }

    const filtered = getFilteredAndSorted(endpoints);
    if (filtered.length === 0) {
      return (
        <EmptyState
          icon="bi-funnel"
          title="No endpoints match the current filters"
          action={<Button variant="secondary" size="sm" className="af-btn-secondary" onClick={clearFilters}>Clear filters</Button>}
        />
      );
    }

    return (
      <div style={{ maxHeight: '500px', overflowY: 'auto' }}>
        <Accordion>
          {filtered.map((endpoint, index) => (
            <Accordion.Item eventKey={String(index)} key={endpoint.id ?? index}>
              <Accordion.Header>
                <div className="d-flex justify-content-between align-items-center w-100 me-3 gap-2">
                  <span className="af-mono small text-break flex-grow-1" style={{ color: 'var(--af-info-icon)' }}>
                    {endpoint.url}
                  </span>
                  <i
                    role="button"
                    className="bi bi-box-arrow-up-right"
                    style={{ color: 'var(--af-text-secondary)', cursor: 'pointer' }}
                    title="Open in a new tab"
                    onClick={(e) => { e.stopPropagation(); window.open(endpoint.url, '_blank', 'noopener,noreferrer'); }}
                  />
                  {endpoint.status_code && <HttpStatusCode code={endpoint.status_code} />}
                </div>
              </Accordion.Header>
              <Accordion.Body>
                <Table size="sm" variant="dark" className="mb-0">
                  <tbody>
                    <tr>
                      <td width="20%"><strong>Domain</strong></td>
                      <td className="af-mono">{endpoint.domain || '-'}</td>
                    </tr>
                    <tr>
                      <td><strong>Path</strong></td>
                      <td className="af-mono text-break">{endpoint.path || '-'}</td>
                    </tr>
                    <tr>
                      <td><strong>Normalized</strong></td>
                      <td className="af-mono text-break">{endpoint.normalized_path || '-'}</td>
                    </tr>
                  </tbody>
                </Table>

                {endpoint.parameters && endpoint.parameters.length > 0 && (
                  <>
                    <h6 className="mt-3 mb-2 small fw-semibold">Parameters</h6>
                    <Table size="sm" variant="dark" striped>
                      <thead>
                        <tr>
                          <th width="20%">Type</th>
                          <th width="30%">Name</th>
                          <th>Example Value</th>
                        </tr>
                      </thead>
                      <tbody>
                        {endpoint.parameters.map((param, idx) => (
                          <tr key={idx}>
                            <td><Badge bg={param.type === 'query' ? 'info' : 'warning'}>{param.type}</Badge></td>
                            <td><code>{param.name}</code></td>
                            <td><code>{param.example_value || '-'}</code></td>
                          </tr>
                        ))}
                      </tbody>
                    </Table>
                  </>
                )}
              </Accordion.Body>
            </Accordion.Item>
          ))}
        </Accordion>
      </div>
    );
  };

  return (
    <AppModal
      show={show}
      onHide={handleClose}
      title="LinkFinder URL Scan Results"
      badge={mostRecentLinkFinderURLScan && <StatusPill status={mostRecentLinkFinderURLScan.status} />}
      subtitle={
        mostRecentLinkFinderURLScan
          ? [
              mostRecentLinkFinderURLScan.created_at ? new Date(mostRecentLinkFinderURLScan.created_at).toLocaleString() : null,
              mostRecentLinkFinderURLScan.execution_time ? `Duration: ${formatDuration(mostRecentLinkFinderURLScan.execution_time)}` : null,
            ].filter(Boolean).join(' | ')
          : null
      }
      size="xl"
      showDefaultClose
    >
      {loading ? (
        <LoadingState message="Loading LinkFinder endpoints..." />
      ) : error ? (
        <ErrorBanner error={error} />
      ) : (
        <>
          <FilterBar
            totalCount={currentList.length}
            filteredCount={visibleCurrent.length}
            sortOptions={SORT_OPTIONS}
            sortValue={sortBy}
            onSortChange={setSortBy}
            hasActiveFilters={hasActiveFilters}
            onClearFilters={clearFilters}
            onCopy={handleCopyFiltered}
            copied={copied}
            onExportCsv={handleExportCsv}
            extraActions={
              <Button variant="secondary" size="sm" className="af-btn-secondary" onClick={addSearchFilter}>
                <i className="bi bi-plus-lg me-1" aria-hidden="true" />
                Add Filter
              </Button>
            }
          />

          <div className="mb-3">
            {searchFilters.map((filter, index) => (
              <div key={index} className="mb-2">
                <InputGroup size="sm">
                  <Form.Select
                    value={filter.isNegative ? 'negative' : 'positive'}
                    onChange={(e) => updateSearchFilter(index, 'isNegative', e.target.value === 'negative')}
                    style={{ maxWidth: '120px' }}
                    aria-label="Filter match mode"
                  >
                    <option value="positive">Contains</option>
                    <option value="negative">Excludes</option>
                  </Form.Select>
                  <Form.Control
                    type="search"
                    placeholder="Search URLs, domains, or paths..."
                    aria-label="Search endpoints"
                    value={filter.searchTerm}
                    onChange={(e) => updateSearchFilter(index, 'searchTerm', e.target.value)}
                  />
                  {searchFilters.length > 1 && (
                    <Button variant="secondary" size="sm" className="af-btn-secondary" onClick={() => removeSearchFilter(index)} aria-label="Remove filter">
                      <i className="bi bi-x-lg" aria-hidden="true" />
                    </Button>
                  )}
                </InputGroup>
              </div>
            ))}
          </div>

          <Tabs activeKey={activeTab} onSelect={(k) => setActiveTab(k)} className="mb-3">
            <Tab eventKey="direct" title={`Direct (${formatCount(directEndpoints.length)})`}>
              {renderEndpoints(directEndpoints)}
            </Tab>
            <Tab eventKey="adjacent" title={`Adjacent (${formatCount(adjacentEndpoints.length)})`}>
              {renderEndpoints(adjacentEndpoints)}
            </Tab>
          </Tabs>
        </>
      )}
    </AppModal>
  );
};
