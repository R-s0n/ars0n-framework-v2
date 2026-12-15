import { useState, useMemo } from 'react';
import { Button } from 'react-bootstrap';
import VirtualizedList from '../components/VirtualizedList';
import useTargetURLs from '../hooks/useTargetURLs';
import { AppModal, FilterBar, HttpStatusCode, StatusPill, EmptyState } from '../components/ui';
import { compareValues, formatCount, matchesQuery } from '../utils/formatters';

const getNullStringValue = (field) => {
  if (!field) return null;
  return field.String || null;
};

const getScreenshotSrc = (item) => {
  if (item.screenshot) return `data:image/png;base64,${item.screenshot}`;
  if (item.has_screenshot && item.id) return `/api/api/target-urls/${item.id}/screenshot`;
  return null;
};

const SORT_OPTIONS = [
  { value: 'status:asc', label: 'Sort: Status (Low-High)' },
  { value: 'status:desc', label: 'Sort: Status (High-Low)' },
  { value: 'url:asc', label: 'Sort: URL (A-Z)' },
  { value: 'url:desc', label: 'Sort: URL (Z-A)' },
];

const ScreenshotResultsModal = ({
  showScreenshotResultsModal,
  handleCloseScreenshotResultsModal,
  activeTarget,
  onPopulateBurp,
}) => {
  const [expandedIndex, setExpandedIndex] = useState(null);
  const [copySuccess, setCopySuccess] = useState(false);
  const [query, setQuery] = useState('');
  const [statusBucket, setStatusBucket] = useState('all');
  const [sortBy, setSortBy] = useState('status:asc');

  const { data: rawTargetURLs = [] } = useTargetURLs(activeTarget?.id, {
    projection: 'lean',
    enabled: showScreenshotResultsModal,
  });

  const targetURLs = useMemo(() => {
    const filtered = rawTargetURLs.filter((item) => {
      if (statusBucket !== 'all') {
        const code = Number(item.status_code || 0);
        if (Math.floor(code / 100) !== Number(statusBucket)) return false;
      }
      if (query.trim()) {
        const haystack = [
          item.url,
          getNullStringValue(item.title),
          getNullStringValue(item.web_server),
          ...(item.technologies || []).map((t) => getNullStringValue(t)),
        ].filter(Boolean).join(' ');
        if (!matchesQuery(haystack, query)) return false;
      }
      return true;
    });

    const [field, dir] = sortBy.split(':');
    const mult = dir === 'desc' ? -1 : 1;
    return [...filtered].sort((a, b) => {
      if (field === 'url') return compareValues(a.url || '', b.url || '') * mult;
      return compareValues(a.status_code || 9999, b.status_code || 9999) * mult;
    });
  }, [rawTargetURLs, query, statusBucket, sortBy]);

  const handleExpand = (index) => {
    setExpandedIndex(expandedIndex === index ? null : index);
  };

  const handleCopyFilteredUrls = () => {
    const urls = targetURLs.map((item) => item.url).filter(Boolean).join('\n');
    if (urls && navigator.clipboard?.writeText) {
      navigator.clipboard.writeText(urls).then(() => {
        setCopySuccess(true);
        setTimeout(() => setCopySuccess(false), 1800);
      }).catch((err) => {
        console.error('Failed to copy URLs:', err);
      });
    }
  };

  const handlePopulateBurp = () => {
    const urls = targetURLs.map((item) => item.url).filter(Boolean).join('\n');
    if (urls && onPopulateBurp) {
      onPopulateBurp(urls);
      handleCloseScreenshotResultsModal();
    }
  };

  const facets = [
    {
      key: 'status',
      label: 'Filter by HTTP status class',
      value: statusBucket,
      onChange: setStatusBucket,
      options: [
        { value: 'all', label: 'All Statuses' },
        { value: '2', label: '2xx Success' },
        { value: '3', label: '3xx Redirect' },
        { value: '4', label: '4xx Client Error' },
        { value: '5', label: '5xx Server Error' },
      ],
    },
  ];

  return (
    <AppModal
      show={showScreenshotResultsModal}
      onHide={handleCloseScreenshotResultsModal}
      title="Screenshot Results"
      badge={<span className="af-tag af-num">{formatCount(rawTargetURLs.length)} URLs</span>}
      size="xl"
      showDefaultClose
    >
      <FilterBar
        searchValue={query}
        onSearchChange={setQuery}
        searchPlaceholder="Filter hosts, titles, servers, or tech... (use -term to exclude)"
        totalCount={rawTargetURLs.length}
        filteredCount={targetURLs.length}
        facets={facets}
        sortOptions={SORT_OPTIONS}
        sortValue={sortBy}
        onSortChange={setSortBy}
        hasActiveFilters={Boolean(query.trim() || statusBucket !== 'all')}
        onClearFilters={() => {
          setQuery('');
          setStatusBucket('all');
        }}
        onCopy={handleCopyFilteredUrls}
        copied={copySuccess}
        extraActions={
          onPopulateBurp && (
            <Button
              variant="secondary"
              size="sm"
              className="af-btn-secondary"
              onClick={handlePopulateBurp}
              disabled={targetURLs.length === 0}
            >
              Populate Burp
            </Button>
          )
        }
      />

      {targetURLs.length === 0 ? (
        <EmptyState
          icon="bi-image"
          title="No screenshots to display"
          description={rawTargetURLs.length > 0 ? 'Adjust or clear your filters to see captured screenshots.' : 'Run MetaData Reconnaissance to capture live screenshots.'}
        />
      ) : (
        <VirtualizedList
          items={targetURLs}
          height="62vh"
          estimatedItemSize={240}
          itemKey={(item, index) => item.id || index}
          renderItem={(targetURL, index) => (
            <div className="screenshot-item pb-4">
              <div className="d-flex flex-column mb-2">
                <div className="d-flex justify-content-between align-items-center gap-2">
                  <h6 className="mb-0 text-break flex-grow-1 af-mono small">
                    <a
                      href={targetURL.url}
                      target="_blank"
                      rel="noopener noreferrer"
                      className="text-decoration-none"
                      style={{ color: 'var(--af-text)' }}
                    >
                      {targetURL.url}
                    </a>
                  </h6>
                  <button
                    type="button"
                    onClick={() => handleExpand(index)}
                    className="btn btn-sm af-btn-secondary"
                    style={{ minWidth: '32px', height: '32px', padding: '4px' }}
                    title={expandedIndex === index ? 'Collapse screenshot' : 'Expand screenshot'}
                    aria-label={expandedIndex === index ? 'Collapse screenshot' : 'Expand screenshot'}
                  >
                    <i className={`bi ${expandedIndex === index ? 'bi-fullscreen-exit' : 'bi-arrows-fullscreen'}`} aria-hidden="true" />
                  </button>
                </div>
                <div className="d-flex flex-wrap gap-2 align-items-center mt-2">
                  {targetURL.status_code && <HttpStatusCode code={targetURL.status_code} />}
                  {getNullStringValue(targetURL.web_server) && (
                    <span className="af-tag af-mono">{getNullStringValue(targetURL.web_server)}</span>
                  )}
                  {targetURL.technologies && targetURL.technologies.map((tech, techIndex) => (
                    <span key={techIndex} className="af-tag">{getNullStringValue(tech)}</span>
                  ))}
                  {getNullStringValue(targetURL.title) && (
                    <span className="small" style={{ color: 'var(--af-text-secondary)' }}>
                      {getNullStringValue(targetURL.title)}
                    </span>
                  )}
                  {targetURL.newly_discovered && <StatusPill label="New" tone="success" />}
                  {targetURL.no_longer_live && <StatusPill label="Offline" tone="danger" />}
                </div>
              </div>
              {getScreenshotSrc(targetURL) && (
                <div
                  style={{
                    height: expandedIndex === index ? '500px' : '150px',
                    overflow: 'hidden',
                    border: '1px solid var(--af-border-hairline)',
                    borderRadius: 'var(--af-radius-sm)',
                    transition: 'height 0.25s ease-in-out',
                  }}
                >
                  <img
                    src={getScreenshotSrc(targetURL)}
                    loading="lazy"
                    alt={`Screenshot of ${targetURL.url}`}
                    style={{
                      width: '100%',
                      height: expandedIndex === index ? '500px' : '150px',
                      objectFit: 'contain',
                      backgroundColor: 'var(--af-surface-sunken)',
                      transition: 'height 0.25s ease-in-out',
                    }}
                  />
                </div>
              )}
            </div>
          )}
        />
      )}
    </AppModal>
  );
};

export default ScreenshotResultsModal;
