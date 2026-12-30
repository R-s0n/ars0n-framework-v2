import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { AppModal, Button, ErrorBanner, LoadingState, showToast } from '../components/ui';
import { formatCount } from '../utils/formatters';
import { copyToClipboard } from '../utils/miscUtils';
import {
  assetKindHeading,
  assetKindNoun,
  assetKindsForTargetType,
  duplicateDayKeys,
  formatFoundByList,
  formatFoundBySummary,
  formatFreshDate,
  localDayKey,
} from '../utils/freshDates';

const PAGE_LIMIT = 200;

function csvCell(val) {
  const s = String(val ?? '');
  if (/[",\n\r]/.test(s)) {
    return `"${s.replace(/"/g, '""')}"`;
  }
  return s;
}

function triggerDownload(filename, content, mime) {
  const blob = new Blob([content], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  URL.revokeObjectURL(url);
}

function tagLabel(tag) {
  if (tag === 'new') return 'New';
  if (tag === 'back') return 'Back';
  if (tag === 'gone') return 'Gone';
  return '';
}

function formatLastAnswer(kind, la) {
  if (!la || typeof la !== 'object') return '';
  if (kind === 'network_ranges') {
    const parts = [];
    if (la.owner) parts.push(la.owner);
    if (la.asn) parts.push(la.asn);
    if (la.country) parts.push(la.country);
    return parts.length > 0 ? `Owner: ${parts.join(' \u00b7 ')}` : '';
  }
  const parts = [];
  if (typeof la.status === 'number' && la.status > 0) parts.push(`HTTP ${la.status}`);
  if (la.title) parts.push(la.title);
  if (la.ip) parts.push(la.ip);
  return parts.length > 0 ? `Last answer: ${parts.join(' \u00b7 ')}` : '';
}

function storyHeadingFor(item, now) {
  const first = formatFreshDate(item.first_found, { now });
  const last = formatFreshDate(item.last_found, { now });
  const gone = formatFreshDate(item.gone_since || item.last_found, { now });
  if (item.tag === 'new') {
    return first
      ? `First found ${first}. No earlier scan had it.`
      : 'No earlier scan had it.';
  }
  if (item.tag === 'back') {
    if (item.removed_at) {
      return `Back ${last || 'in the newest scan'}. You took this out on ${formatFreshDate(item.removed_at, { now })}.`;
    }
    if (item.gone_since) {
      return `Back ${last || 'in the newest scan'}. Was gone since ${formatFreshDate(item.gone_since, { now })}.`;
    }
    return `Back ${last || 'in the newest scan'}. Was missing from the previous scan.`;
  }
  if (item.tag === 'gone') {
    return `Gone since ${gone || 'a recent scan'}.${first ? ` First found ${first}` : ''}${last ? `, last found ${last}.` : '.'}`;
  }
  if (first && last) {
    return first === last
      ? `First and last found ${first}.`
      : `First found ${first}, last found ${last}.`;
  }
  return first ? `First found ${first}.` : '';
}

function columnHeadingFor(kind) {
  switch (kind) {
    case 'network_ranges':
      return 'Range';
    case 'root_domains':
      return 'Root domain';
    case 'web_servers':
      return 'Web server';
    case 'subdomains':
    default:
      return 'Subdomain';
  }
}

/**
 * Full asset list & history sheet (BUILD.md section 6), replacing UniqueSubdomainsModal.
 * Supports Subdomains & Web servers (Wildcard) and Root domains, Web servers & Network ranges (Company),
 * with There now / New or back / Gone views, 6-scan strip, expandable stories, workflow links,
 * server search/pagination, copy, and CSV/JSON export.
 */
export default function AssetListModal({
  show,
  onHide,
  target = null,
  initialKind = 'subdomains',
  initialView = 'now',
  onOpenTarget = null,
  onStartWorkflow = null,
  fallbackItems = null,
}) {
  const targetId = target?.id || null;
  const targetType = target?.type || 'Wildcard';
  const kindChoices = useMemo(() => {
    const list = assetKindsForTargetType(targetType);
    if (list.length > 0) return list;
    return [{ key: initialKind || 'subdomains', label: assetKindHeading(initialKind || 'subdomains') }];
  }, [targetType, initialKind]);

  const [kind, setKind] = useState(initialKind || kindChoices[0]?.key || 'subdomains');
  const [view, setView] = useState(initialView || 'now');
  const [query, setQuery] = useState('');
  const [debouncedQuery, setDebouncedQuery] = useState('');
  const [data, setData] = useState(null);
  const [items, setItems] = useState([]);
  const [loading, setLoading] = useState(false);
  const [loadingMore, setLoadingMore] = useState(false);
  const [error, setError] = useState('');
  const [expanded, setExpanded] = useState(() => new Set());
  const reqSeqRef = useRef(0);

  // Sync kind & view whenever modal opens with new initial props.
  useEffect(() => {
    if (!show) return;
    const validKind = kindChoices.some((c) => c.key === initialKind)
      ? initialKind
      : (kindChoices[0]?.key || 'subdomains');
    setKind(validKind);
    setView(initialView === 'new' || initialView === 'gone' ? initialView : 'now');
    setQuery('');
    setDebouncedQuery('');
    setExpanded(new Set());
  }, [show, initialKind, initialView, kindChoices]);

  useEffect(() => {
    const timer = setTimeout(() => setDebouncedQuery(query.trim()), 200);
    return () => clearTimeout(timer);
  }, [query]);

  const fetchPage = useCallback(
    async ({ offset = 0, append = false } = {}) => {
      if (!show || !targetId) {
        if (Array.isArray(fallbackItems)) {
          const filtered = debouncedQuery
            ? fallbackItems.filter((s) => String(s).toLowerCase().includes(debouncedQuery.toLowerCase()))
            : fallbackItems;
          const mapped = filtered.map((s) => ({
            item: s,
            label: s,
            tag: '',
            found_by: [],
            in_scans: [],
          }));
          setData({
            counts: { now: fallbackItems.length, new: 0, back: 0, gone: 0, gone_since_last: 0 },
            scans: [],
            total: mapped.length,
            items: mapped,
          });
          setItems(mapped);
        }
        return;
      }

      const seq = ++reqSeqRef.current;
      if (append) setLoadingMore(true);
      else setLoading(true);
      setError('');

      try {
        const params = new URLSearchParams({
          kind,
          view,
          q: debouncedQuery,
          limit: String(PAGE_LIMIT),
          offset: String(offset),
        });
        const res = await fetch(
          `/api/scopetarget/${encodeURIComponent(targetId)}/assets?${params.toString()}`
        );
        if (!res.ok) {
          const msg = await res.text().catch(() => '');
          throw new Error(msg || `Could not load ${assetKindNoun(kind)} (${res.status})`);
        }
        const json = await res.json();
        if (seq !== reqSeqRef.current) return;
        const pageItems = Array.isArray(json?.items) ? json.items : [];
        setData(json);
        setItems((prev) => (append ? [...prev, ...pageItems] : pageItems));
      } catch (err) {
        if (seq === reqSeqRef.current) {
          setError(err?.message || `Could not load ${assetKindNoun(kind)}.`);
        }
      } finally {
        if (seq === reqSeqRef.current) {
          setLoading(false);
          setLoadingMore(false);
        }
      }
    },
    [show, targetId, kind, view, debouncedQuery, fallbackItems]
  );

  useEffect(() => {
    if (!show) return;
    fetchPage({ offset: 0, append: false });
  }, [show, fetchPage]);

  const now = useMemo(() => new Date(), [data]);
  const counts = data?.counts || { now: 0, new: 0, back: 0, gone: 0, gone_since_last: 0 };
  const newOrBackCount = (counts.new || 0) + (counts.back || 0);
  const scans = Array.isArray(data?.scans) ? data.scans : [];
  const dupDays = useMemo(() => duplicateDayKeys(scans), [scans]);
  const total = typeof data?.total === 'number' ? data.total : items.length;
  const hasMore = items.length < total;
  const hasWorkflowCol = kind === 'web_servers' || kind === 'root_domains';

  const scanDatesFormatted = useMemo(
    () =>
      scans.map((ts) =>
        formatFreshDate(ts, {
          now,
          short: true,
          capitalize: true,
          includeTime: dupDays.has(localDayKey(ts)),
        })
      ),
    [scans, now, dupDays]
  );

  const subline = useMemo(() => {
    if (!data?.newest) return 'No scans recorded yet.';
    const newestStr = formatFreshDate(data.newest, {
      now,
      includeTime: dupDays.has(localDayKey(data.newest)),
    });
    if (!data.compared_with) {
      return `First scan ${newestStr}. From the next scan on, new and gone items are marked here.`;
    }
    const cmpStr = formatFreshDate(data.compared_with, {
      now,
      includeTime: dupDays.has(localDayKey(data.compared_with)),
    });
    return `Newest scan ${newestStr} \u00b7 compared with ${cmpStr}`;
  }, [data, now, dupDays]);

  const toggleExpand = (itemKey) => {
    setExpanded((prev) => {
      const next = new Set(prev);
      if (next.has(itemKey)) next.delete(itemKey);
      else next.add(itemKey);
      return next;
    });
  };

  const handleCopyAll = async () => {
    const text = items.map((it) => it.label || it.item).join('\n');
    if (!text) return;
    try {
      await copyToClipboard(text);
      showToast({
        variant: 'success',
        title: `Copied ${formatCount(items.length)} ${assetKindNoun(kind, items.length)}`,
      });
    } catch {
      showToast({ variant: 'danger', title: 'Could not copy to clipboard' });
    }
  };

  const handleExportCSV = () => {
    if (items.length === 0) return;
    const header = ['item', 'tag', 'first_found', 'last_found', 'found_by'];
    if (hasWorkflowCol) header.push('workflow_percent');
    const lines = [header.join(',')];
    for (const it of items) {
      const cols = [
        csvCell(it.label || it.item),
        csvCell(it.tag || ''),
        csvCell(it.first_found || ''),
        csvCell(it.last_found || ''),
        csvCell((it.found_by || []).join('; ')),
      ];
      if (hasWorkflowCol) {
        cols.push(csvCell(typeof it.percent === 'number' ? `${it.percent}%` : ''));
      }
      lines.push(cols.join(','));
    }
    triggerDownload(`${kind}-${view}.csv`, lines.join('\n'), 'text/csv;charset=utf-8');
  };

  const handleExportJSON = () => {
    if (items.length === 0) return;
    triggerDownload(
      `${kind}-${view}.json`,
      JSON.stringify(items, null, 2),
      'application/json;charset=utf-8'
    );
  };

  const handleRowWorkflowClick = (item) => {
    if (item.target_id && typeof onOpenTarget === 'function') {
      onHide?.();
      onOpenTarget(item.target_id, kind);
      return;
    }
    if (typeof onStartWorkflow === 'function') {
      onHide?.();
      onStartWorkflow(kind, item);
    }
  };

  const renderRow = (item) => {
    const key = `${item.item}:${item.tag || 'cur'}`;
    const isOpen = expanded.has(key);
    const displayName = item.label || item.item;
    const tag = item.tag || '';
    const rowCls = [
      'af-asset-row-wrap',
      tag === 'new' ? 'is-new' : '',
      tag === 'back' ? 'is-back' : '',
      tag === 'gone' ? 'is-gone' : '',
    ]
      .filter(Boolean)
      .join(' ');

    const inScans = Array.isArray(item.in_scans) ? item.in_scans : [];
    const firstShort = formatFreshDate(item.first_found, { now, short: true, capitalize: true });
    const lastShort = formatFreshDate(item.last_found, { now, short: true, capitalize: true });
    const foundBySummary = formatFoundBySummary(item.found_by);
    const foundByFull = formatFoundByList(item.found_by);
    const lastAnswerLine = formatLastAnswer(kind, item.last_answer);
    const showKeptNote = kind === 'web_servers' && tag === 'gone' && Boolean(item.target_id);

    return (
      <div key={key} className={rowCls} role="listitem">
        <div className="af-asset-row">
          <div className="af-asset-col-name">
            {tag && (
              <span className={`af-fresh-tag af-fresh-tag--${tag}`}>
                {tagLabel(tag)}
              </span>
            )}
            <span className="af-asset-mono">{displayName}</span>
          </div>

          <div
            className="af-asset-col-dots"
            aria-label={`Seen in ${inScans.filter(Boolean).length} of the last ${inScans.length} scans`}
          >
            {inScans.map((present, idx) => {
              const isLast = idx === inScans.length - 1;
              const isFresh = present && isLast && (tag === 'new' || tag === 'back');
              const dt = scanDatesFormatted[idx] || `Scan ${idx + 1}`;
              return (
                <span
                  key={idx}
                  className={`af-scan-dot${present ? ' is-on' : ''}${isFresh ? ' is-fresh' : ''}`}
                  title={`${dt}: ${present ? 'found' : 'not found'}`}
                />
              );
            })}
          </div>

          <div className="af-asset-col-date">
            <span className="af-asset-narrow-lbl">First: </span>
            {firstShort || '-'}
          </div>

          <div className="af-asset-col-date">
            <span className="af-asset-narrow-lbl">Last: </span>
            {lastShort || '-'}
          </div>

          <div className="af-asset-col-by" title={foundByFull || undefined}>
            {foundBySummary || '-'}
          </div>

          {hasWorkflowCol && (
            <div className="af-asset-col-wf">
              {item.target_id ? (
                <button
                  type="button"
                  className="af-fresh-inline-link"
                  onClick={() => handleRowWorkflowClick(item)}
                >
                  {typeof item.percent === 'number' ? `${item.percent}%` : 'Open'}
                </button>
              ) : tag !== 'gone' ? (
                <button
                  type="button"
                  className="af-fresh-inline-link"
                  onClick={() => handleRowWorkflowClick(item)}
                >
                  Start
                </button>
              ) : (
                <span className="af-overview-quiet">-</span>
              )}
            </div>
          )}

          <button
            type="button"
            className="af-asset-expand"
            aria-expanded={isOpen}
            aria-label={`${isOpen ? 'Hide' : 'Show'} history for ${displayName}`}
            onClick={() => toggleExpand(key)}
          >
            <i
              className={`bi ${isOpen ? 'bi-chevron-up' : 'bi-chevron-down'}`}
              aria-hidden="true"
            />
          </button>
        </div>

        {isOpen && (
          <div className="af-asset-story">
            <span className="af-asset-story-head">{storyHeadingFor(item, now)}</span>
            {foundByFull && (
              <span className="af-asset-story-line">{`Found by ${foundByFull}.`}</span>
            )}
            {lastAnswerLine && (
              <span className="af-asset-story-line">{lastAnswerLine}</span>
            )}
            {showKeptNote && (
              <span className="af-asset-story-line">
                Your URL workflow, notes and results are kept. It no longer counts toward your percentage.
              </span>
            )}
          </div>
        )}
      </div>
    );
  };

  const renderColsHeader = () => (
    <div className="af-asset-cols" aria-hidden="true">
      <div className="af-asset-col-name">{columnHeadingFor(kind)}</div>
      <div className="af-asset-col-dots">Last 6 scans</div>
      <div className="af-asset-col-date">First</div>
      <div className="af-asset-col-date">Last</div>
      <div className="af-asset-col-by">Found by</div>
      {hasWorkflowCol && <div className="af-asset-col-wf">Workflow</div>}
      <div style={{ flex: '0 0 40px' }} />
    </div>
  );

  const goneSinceLast = useMemo(
    () => (view === 'gone' ? items.filter((it) => it.gone_since_last) : []),
    [view, items]
  );
  const goneEarlier = useMemo(
    () => (view === 'gone' ? items.filter((it) => !it.gone_since_last) : []),
    [view, items]
  );

  const footerMeta = total > 0
    ? `Showing ${formatCount(items.length)} of ${formatCount(total)} ${assetKindNoun(kind, total)}`
    : '';

  return (
    <AppModal
      show={show}
      onHide={onHide}
      title={assetKindHeading(kind)}
      lead={target?.scope_target ? `${target.scope_target} \u00b7 ${subline}` : subline}
      size="xl"
      surface="sheet"
      showDefaultClose
      footerMeta={footerMeta}
    >
      <div className="af-asset-modal-wrap">
        <div className="af-asset-top">
          {kindChoices.length > 1 && (
            <div className="af-asset-kind-switch" role="group" aria-label="Asset list">
              {kindChoices.map((c) => (
                <button
                  key={c.key}
                  type="button"
                  className={`af-asset-kind-btn${kind === c.key ? ' is-active' : ''}`}
                  aria-pressed={kind === c.key}
                  onClick={() => {
                    setKind(c.key);
                    setExpanded(new Set());
                  }}
                >
                  {c.label}
                </button>
              ))}
            </div>
          )}

          <div className="d-flex flex-wrap gap-2">
            <Button
              tier="secondary"
              size="sm"
              disabled={items.length === 0}
              onClick={handleCopyAll}
            >
              Copy
            </Button>
            <Button
              tier="secondary"
              size="sm"
              disabled={items.length === 0}
              onClick={handleExportCSV}
            >
              CSV
            </Button>
            <Button
              tier="secondary"
              size="sm"
              disabled={items.length === 0}
              onClick={handleExportJSON}
            >
              JSON
            </Button>
          </div>
        </div>

        <div className="af-asset-tabs" role="group" aria-label="Filter by status">
          <button
            type="button"
            className={`af-asset-tab${view === 'now' ? ' is-active' : ''}`}
            aria-pressed={view === 'now'}
            onClick={() => setView('now')}
          >
            <span className="af-asset-tab-num">{formatCount(counts.now || 0)}</span>
            <span className="af-asset-tab-name">There now</span>
            <span className="af-asset-tab-hint">What the newest scans found</span>
          </button>

          <button
            type="button"
            className={`af-asset-tab af-asset-tab--new${view === 'new' ? ' is-active' : ''}`}
            aria-pressed={view === 'new'}
            onClick={() => setView('new')}
          >
            <span className={`af-asset-tab-num${newOrBackCount > 0 ? ' has-hits' : ''}`}>
              {formatCount(newOrBackCount)}
            </span>
            <span className="af-asset-tab-name">New or back</span>
            <span className="af-asset-tab-hint">
              {data?.compared_with
                ? `Since ${formatFreshDate(data.compared_with, { now })}`
                : 'From the next scan on'}
            </span>
          </button>

          <button
            type="button"
            className={`af-asset-tab af-asset-tab--gone${view === 'gone' ? ' is-active' : ''}`}
            aria-pressed={view === 'gone'}
            onClick={() => setView('gone')}
          >
            <span className="af-asset-tab-num">{formatCount(counts.gone || 0)}</span>
            <span className="af-asset-tab-name">Gone</span>
            <span className="af-asset-tab-hint">Not in the newest scan, kept in history</span>
          </button>
        </div>

        <div className="af-asset-toolbar">
          <input
            type="search"
            className="af-asset-search"
            aria-label={`Search ${assetKindNoun(kind)}`}
            placeholder={`Filter ${assetKindNoun(kind)}...`}
            value={query}
            onChange={(e) => setQuery(e.target.value)}
          />
          {scans.length > 0 && (
            <span className="af-asset-foot-note">
              {`Showing ${scans.length} ${scans.length === 1 ? 'scan' : 'scans'} (oldest on the left, newest on the right).`}
            </span>
          )}
        </div>

        {error && (
          <ErrorBanner error={error} onRetry={() => fetchPage({ offset: 0, append: false })} />
        )}

        {loading ? (
          <LoadingState message={`Loading ${assetKindNoun(kind)}...`} />
        ) : items.length === 0 ? (
          <div className="af-nested-empty">
            {debouncedQuery
              ? `No ${assetKindNoun(kind)} match "${debouncedQuery}".`
              : view === 'new'
                ? `No new or returned ${assetKindNoun(kind)} since the last comparison.`
                : view === 'gone'
                  ? `No ${assetKindNoun(kind)} have left the list.`
                  : `No ${assetKindNoun(kind)} recorded yet.`}
          </div>
        ) : view === 'gone' ? (
          <>
            {goneSinceLast.length > 0 && (
              <>
                <h3 className="af-asset-group-title">
                  {`Since the last scan (${formatCount(counts.gone_since_last || goneSinceLast.length)})`}
                </h3>
                <div className="af-asset-card" role="list" aria-label="Gone since the last scan">
                  {renderColsHeader()}
                  {goneSinceLast.map(renderRow)}
                </div>
              </>
            )}
            {goneEarlier.length > 0 && (
              <>
                <h3 className="af-asset-group-title">
                  {`Earlier (${formatCount(Math.max(0, (counts.gone || 0) - (counts.gone_since_last || 0)) || goneEarlier.length)})`}
                </h3>
                <div className="af-asset-card" role="list" aria-label="Gone earlier">
                  {renderColsHeader()}
                  {goneEarlier.map(renderRow)}
                </div>
              </>
            )}
          </>
        ) : (
          <div className="af-asset-card" role="list" aria-label={assetKindHeading(kind)}>
            {renderColsHeader()}
            {items.map(renderRow)}
          </div>
        )}

        {hasMore && !loading && (
          <div className="d-flex justify-content-center">
            <Button
              tier="secondary"
              size="md"
              busy={loadingMore}
              busyLabel="Loading..."
              onClick={() => fetchPage({ offset: items.length, append: true })}
            >
              {`Load more (${formatCount(total - items.length)} left)`}
            </Button>
          </div>
        )}
      </div>
    </AppModal>
  );
}
