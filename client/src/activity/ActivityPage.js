import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { Form } from 'react-bootstrap';
import { Button, Callout, DataTable, EmptyState, StatusPill, TimeAgo } from '../components/ui';
import { useActivity } from '../shell/ActivityProvider';
import { RunningJobRow } from '../shell/ActivityDrawer';
import { formatActivityCancelledLine, mapServerActivityItem } from '../scan/activityMapper';
import { formatCount, formatDuration, parseServerTime } from '../utils/formatters';

const PAGE = 100;

const OUTCOMES = [
  ['completed', 'Completed'],
  ['partial', 'Partial'],
  ['failed', 'Failed'],
  ['cancelled', 'Cancelled'],
  ['interrupted', 'Interrupted'],
];

const STARTED_BY = [
  ['browser', 'A person'],
  ['mcp', 'AI assistant'],
  ['auto_scan', 'Auto scan'],
  ['api', 'API'],
];

function startedByText(job) {
  if (job.parent?.kind === 'auto_scan') return 'Auto scan';
  const via = job.startedBy?.via;
  if (via === 'mcp') return 'AI assistant';
  if (via === 'auto_scan') return 'Auto scan';
  if (via === 'api') return 'API';
  if (via) return job.startedBy.you ? 'You' : job.startedBy.name || 'A person';
  return '-';
}

function resultText(job) {
  if (job.status === 'cancelled') return formatActivityCancelledLine(job);
  if (job.status === 'completed') return job.resultSummary || '-';
  return [job.error || job.partialReason, job.resultSummary].filter(Boolean).join(' \u00b7 ') || '-';
}

/**
 * Activity page (`#/activity`): what is running now, and every scan the framework has run.
 */
export default function ActivityPage() {
  const activity = useActivity();
  const {
    running = [], recent = [], scopeTargets = [], activeTarget = null, autoScan = null,
    onNavigateHash, onSelectTarget, hasSectionRoutes, refreshActivity,
  } = activity || {};

  const [filters, setFilters] = useState({ scope_target_id: '', tool: '', state: '', via: '' });
  const [items, setItems] = useState([]);
  const [tools, setTools] = useState([]);
  const [total, setTotal] = useState(null);
  const [cursor, setCursor] = useState('');
  const [status, setStatus] = useState('loading');
  const [error, setError] = useState('');
  const [loadingOlder, setLoadingOlder] = useState(false);
  const requestRef = useRef(0);

  const load = useCallback(async (nextFilters, after = '') => {
    const id = after ? requestRef.current : (requestRef.current += 1);
    const q = new URLSearchParams({ limit: String(PAGE) });
    Object.entries(nextFilters).forEach(([k, v]) => v && q.set(k, v));
    if (after) q.set('cursor', after);
    const res = await fetch(`/api/activity/history?${q}`);
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(data.message || `HTTP ${res.status}`);
    if (id !== requestRef.current) return null; // the filters changed while this was loading
    const mapped = (data.items || []).map((item) => mapServerActivityItem(item)).filter(Boolean);
    setItems((prev) => (after ? [...prev, ...mapped.filter((m) => !prev.some((p) => p.id === m.id))] : mapped));
    setCursor(data.next_cursor || '');
    if (!after) {
      setTotal(typeof data.total === 'number' ? data.total : null);
      setTools(Array.isArray(data.tools) ? data.tools : []);
    }
    return true;
  }, []);

  const reload = useCallback(async (nextFilters, { quiet = false } = {}) => {
    if (!quiet) setStatus('loading');
    setError('');
    try {
      if (await load(nextFilters)) setStatus('ready');
    } catch (err) {
      setError(err.message || 'Could not reach the server.');
      setStatus('error');
    }
  }, [load]);

  useEffect(() => { reload(filters); }, [reload, filters]);

  // A scan that just finished belongs at the top of the history.
  const newestFinished = recent[0]?.id || '';
  const seenFinishedRef = useRef(newestFinished);
  useEffect(() => {
    if (seenFinishedRef.current === newestFinished) return;
    seenFinishedRef.current = newestFinished;
    if (items.length <= PAGE) reload(filters, { quiet: true });
  }, [newestFinished, filters, items.length, reload]);

  const loadOlder = async () => {
    setLoadingOlder(true);
    try {
      await load(filters, cursor);
    } catch (err) {
      setError(err.message || 'Could not reach the server.');
    } finally {
      setLoadingOlder(false);
    }
  };

  const sortedTargets = useMemo(
    () => [...scopeTargets].sort((a, b) => String(a.scope_target).localeCompare(String(b.scope_target))),
    [scopeTargets]
  );
  const setFilter = (key) => (e) => setFilters((prev) => ({ ...prev, [key]: e.target.value }));
  const filtered = Object.values(filters).some(Boolean);

  const openJob = (job) => {
    if (!job.sectionHash) return;
    if (job.scopeTargetId && job.scopeTargetId !== activeTarget?.id) onSelectTarget?.(job.scopeTargetId, job.sectionHash);
    else onNavigateHash?.(job.sectionHash);
  };

  const columns = [
    {
      key: 'scan',
      label: 'Scan',
      accessor: (r) => r.displayTitle,
      render: (r) => (
        hasSectionRoutes && r.sectionHash ? (
          <a
            href={r.sectionHash}
            className="af-act-scan"
            onClick={(e) => { e.preventDefault(); openJob(r); }}
          >
            {r.displayTitle}
          </a>
        ) : r.displayTitle
      ),
    },
    { key: 'target', label: 'Target', accessor: (r) => r.scopeTargetLabel || '-', render: (r) => <span className="af-mono">{r.scopeTargetLabel || '-'}</span> },
    { key: 'state', label: 'Outcome', accessor: (r) => r.status, render: (r) => <StatusPill status={r.status} /> },
    { key: 'result', label: 'Result', accessor: resultText, render: (r) => <span title={resultText(r)}>{resultText(r)}</span> },
    { key: 'took', label: 'Took', accessor: (r) => r.durationMs ?? -1, render: (r) => (r.durationMs === null ? '-' : formatDuration(r.durationMs)) },
    { key: 'by', label: 'Started by', accessor: startedByText },
    { key: 'finished', label: 'Finished', accessor: (r) => parseServerTime(r.finishedAt) || 0, render: (r) => <TimeAgo value={r.finishedAt} /> },
  ].map((c) => ({ ...c, sortable: false }));

  return (
    <div className="af-global-page af-act-page">
      <header className="af-global-head">
        <div>
          <h1 className="af-global-title" id="af-section-title" tabIndex={-1}>Activity</h1>
          <p className="af-global-lead">What is running now, and every scan this framework has run.</p>
        </div>
        <a className="af-ui-btn af-ui-btn--secondary af-ui-btn--sm" href="#/ai">Open AI mode</a>
      </header>

      <section aria-labelledby="af-act-now" className="af-act-section">
        <h2 id="af-act-now" className="af-act-h2">Running now</h2>
        {running.length === 0 ? (
          <p className="af-act-none">Nothing is running.</p>
        ) : (
          <div className="af-act-running">
            {running.map((job) => (
              <div key={job.id} className="af-act-card">
                {job.scopeTargetLabel && <span className="af-mono af-act-target">{job.scopeTargetLabel}</span>}
                <RunningJobRow
                  job={job}
                  autoScan={autoScan}
                  activeTargetId={activeTarget?.id || null}
                  hasSectionRoutes={hasSectionRoutes}
                  onNavigateHash={onNavigateHash}
                  onSelectTarget={onSelectTarget}
                  onRefreshActivity={refreshActivity}
                />
              </div>
            ))}
          </div>
        )}
      </section>

      <section aria-labelledby="af-act-history" className="af-act-section">
        <h2 id="af-act-history" className="af-act-h2">
          History
          {total !== null && <span className="af-act-count">{formatCount(total)} {total === 1 ? 'scan' : 'scans'}</span>}
        </h2>
        <div className="af-act-filters">
          <Form.Select size="sm" aria-label="Target" value={filters.scope_target_id} onChange={setFilter('scope_target_id')}>
            <option value="">All targets</option>
            {sortedTargets.map((t) => <option key={t.id} value={t.id}>{t.scope_target}</option>)}
          </Form.Select>
          <Form.Select size="sm" aria-label="Tool" value={filters.tool} onChange={setFilter('tool')}>
            <option value="">All tools</option>
            {tools.map((t) => <option key={t.key} value={t.key}>{`${t.label} (${formatCount(t.count)})`}</option>)}
            {filters.tool && !tools.some((t) => t.key === filters.tool) && <option value={filters.tool}>{filters.tool}</option>}
          </Form.Select>
          <Form.Select size="sm" aria-label="Outcome" value={filters.state} onChange={setFilter('state')}>
            <option value="">All outcomes</option>
            {OUTCOMES.map(([v, label]) => <option key={v} value={v}>{label}</option>)}
          </Form.Select>
          <Form.Select size="sm" aria-label="Started by" value={filters.via} onChange={setFilter('via')}>
            <option value="">Started by anyone</option>
            {STARTED_BY.map(([v, label]) => <option key={v} value={v}>{label}</option>)}
          </Form.Select>
          {filtered && (
            <Button tier="link" size="sm" onClick={() => setFilters({ scope_target_id: '', tool: '', state: '', via: '' })}>
              Clear filters
            </Button>
          )}
        </div>
        {error && status !== 'error' && <Callout tone="danger" compact>Couldn&apos;t load older scans: {error}</Callout>}
        {status === 'ready' && items.length === 0 ? (
          <EmptyState
            title={filtered ? 'No scans match these filters' : 'No scans have finished yet'}
            description={filtered ? 'Change or clear a filter to see more.' : 'Every scan you run is listed here when it ends.'}
          />
        ) : (
          <DataTable
            tableId="activity-history"
            noun={{ one: 'scan', many: 'scans' }}
            rows={items}
            columns={columns}
            rowKey={(r) => r.id}
            columnCap={7}
            filter={false}
            searchable={false}
            maxHeight="none"
            virtualizeAbove={Infinity}
            status={status === 'loading' && items.length === 0 ? 'loading' : status === 'error' ? 'error' : 'ready'}
            stale={status === 'loading' && items.length > 0}
            error={error || null}
            onRetry={() => reload(filters)}
            loadingLabel="Loading history..."
          />
        )}
        {cursor && status !== 'error' && (
          <div>
            <Button tier="secondary" size="sm" busy={loadingOlder} disabled={loadingOlder} onClick={loadOlder}>
              {loadingOlder ? 'Loading\u2026' : 'Show older scans'}
            </Button>
          </div>
        )}
      </section>
    </div>
  );
}
