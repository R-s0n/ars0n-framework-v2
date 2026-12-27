import React, { useEffect, useMemo, useRef, useState } from 'react';
import { Button, Callout, EmptyState, MetricGrid, Spin, StatusPill, TimeAgo } from '../components/ui';
import { useActivity } from '../shell/ActivityProvider';
import { RunningJobRow } from '../shell/ActivityDrawer';
import { useNow } from '../scan/useNow';
import { formatCount, formatDuration, formatElapsedClock } from '../utils/formatters';
import { assistantCallTitle, groupAssistantEvents } from './assistantText';
import { useAssistantEvents } from './useAssistantEvents';
import { readOpenByItself, writeOpenByItself } from './aiModePreference';
import { dismissAssistantNotice } from './useAssistantNotice';

const METRICS_POLL_MS = 10000;

/** Result counts of one target, with how much each has grown since this page opened. */
function useTargetMetrics(target) {
  const [data, setData] = useState({ metrics: {}, definitions: {} });
  const baseRef = useRef(null);
  const targetId = target?.id || null;

  useEffect(() => {
    if (!targetId) return undefined;
    let stopped = false;
    let timer = null;
    const poll = async () => {
      try {
        if (!document.hidden) {
          const res = await fetch('/api/scope-target-metrics');
          const body = res.ok ? await res.json() : null;
          if (stopped) return;
          if (body) {
            const metrics = body.metrics || {};
            if (!baseRef.current) baseRef.current = metrics;
            setData({ metrics, definitions: body.definitions || {} });
          }
        }
      } catch {
        // The counts stay as they were.
      }
      if (!stopped) timer = setTimeout(poll, METRICS_POLL_MS);
    };
    poll();
    return () => { stopped = true; clearTimeout(timer); };
  }, [targetId]);

  const defs = data.definitions[target?.type] || [];
  const now = data.metrics[targetId] || {};
  const base = baseRef.current?.[targetId] || {};
  return defs.map((d) => {
    const value = typeof now[d.key] === 'number' ? now[d.key] : null;
    const grown = value !== null ? value - (base[d.key] || 0) : 0;
    return { key: d.key, label: d.label, value, title: d.hint, sub: grown > 0 ? `${formatCount(grown)} new` : null };
  });
}

function clockTime(iso, offsetMs) {
  const ms = Date.parse(iso);
  return Number.isNaN(ms) ? '' : new Date(ms + offsetMs).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' });
}

function FeedRow({ group, offsetMs }) {
  const { event, count } = group;
  const failed = event.status === 'error';
  return (
    <li className={`af-ai-row${failed ? ' is-failed' : ''}`} data-status={event.status}>
      <span className="af-ai-row-mark" aria-hidden="true">
        {event.status === 'running' ? <Spin size={14} /> : <i className={`bi ${failed ? 'bi-x-lg' : 'bi-check2'}`} />}
      </span>
      <div className="af-ai-row-main">
        <div className="af-ai-row-title">
          {assistantCallTitle(event)}
          {count > 1 && <span className="af-ai-row-count">{count} times</span>}
          {failed && <span className="af-ai-row-failed">Failed</span>}
        </div>
        {(event.detail || event.scope_target) && (
          <div className="af-ai-row-sub">
            {event.scope_target && <span className="af-mono">{event.scope_target.name}</span>}
            {event.scope_target && event.detail && <span aria-hidden="true">{'\u00b7'}</span>}
            {event.detail && <span>{event.detail}</span>}
          </div>
        )}
        {failed && event.error && <div className="af-ai-row-error">{event.error}</div>}
      </div>
      <div className="af-ai-row-time">
        {event.duration_ms !== null && event.duration_ms !== undefined && <span>{formatDuration(event.duration_ms)}</span>}
        <span>{clockTime(event.started_at, offsetMs)}</span>
      </div>
    </li>
  );
}

/**
 * AI mode (`#/ai`): the whole window shows what an AI assistant is doing through the MCP server, the
 * scans it started and the results coming in.
 */
export default function AiModePage({ exitHref = '#/', onExit = null }) {
  const activity = useActivity();
  const {
    running = [], recent = [], scopeTargets = [], activeTarget = null, autoScan = null,
    onNavigateHash, onSelectTarget, hasSectionRoutes, refreshActivity,
  } = activity || {};
  const { status, events, assistant, serverOffsetMs, hasOlder, loadingOlder, loadOlder } = useAssistantEvents();
  const [openByItself, setOpenByItself] = useState(readOpenByItself);
  const [fullScreen, setFullScreen] = useState(() => Boolean(document.fullscreenElement));
  const titleRef = useRef(null);

  useEffect(() => {
    titleRef.current?.focus();
    dismissAssistantNotice();
  }, []);

  useEffect(() => {
    const onChange = () => setFullScreen(Boolean(document.fullscreenElement));
    document.addEventListener('fullscreenchange', onChange);
    return () => document.removeEventListener('fullscreenchange', onChange);
  }, []);

  const leave = () => {
    if (document.fullscreenElement) document.exitFullscreen?.().catch(() => {});
    if (onExit) onExit();
    else window.location.hash = exitHref;
  };

  const toggleFullScreen = () => {
    if (document.fullscreenElement) document.exitFullscreen?.().catch(() => {});
    else document.documentElement.requestFullscreen?.().catch(() => {});
  };

  const current = events.find((e) => e.status === 'running') || null;
  const now = useNow('second', Boolean(current));
  const groups = useMemo(() => groupAssistantEvents(events), [events]);
  const failedCount = events.filter((e) => e.status === 'error').length;

  const focusId = events.find((e) => e.scope_target)?.scope_target?.id || activeTarget?.id || null;
  const target = useMemo(
    () => scopeTargets.find((t) => t.id === focusId) || (activeTarget?.id === focusId ? activeTarget : null),
    [scopeTargets, focusId, activeTarget]
  );
  const metrics = useTargetMetrics(target);

  // Every list keeps what the assistant started first.
  const byAssistantFirst = (a, b) => Number(b.startedBy?.via === 'mcp') - Number(a.startedBy?.via === 'mcp');
  const runningJobs = [...running].sort(byAssistantFirst);
  const finishedJobs = recent.slice(0, 8);

  let nowTitle = 'No assistant is working';
  let nowSub = 'This page updates by itself when one starts.';
  if (current) {
    nowTitle = assistantCallTitle(current);
    nowSub = [current.scope_target?.name, current.detail].filter(Boolean).join(' \u00b7 ') || 'Working';
  } else if (assistant) {
    nowTitle = "Waiting for the assistant's next step";
    nowSub = groups[0] ? `Last step: ${assistantCallTitle(groups[0].event)}` : '';
  }

  return (
    <div className="af-ai">
      <header className="af-ai-bar">
        <img src="/images/logo.avif" alt="" width="28" height="28" />
        <h1 ref={titleRef} tabIndex={-1}>AI mode</h1>
        <StatusPill
          status={assistant ? 'running' : 'not_run'}
          label={assistant ? 'Working' : 'Quiet'}
        />
        {assistant?.client && <span className="af-ai-client">{assistant.client}</span>}
        <span className="af-tb-spacer" />
        <label className="af-ai-auto">
          <input
            type="checkbox"
            checked={openByItself}
            onChange={(e) => { setOpenByItself(e.target.checked); writeOpenByItself(e.target.checked); }}
          />
          <span>Open when an assistant starts</span>
        </label>
        <Button tier="ghost" size="sm" icon={fullScreen ? 'bi-fullscreen-exit' : 'bi-arrows-fullscreen'} onClick={toggleFullScreen}>
          {fullScreen ? 'Leave full screen' : 'Full screen'}
        </Button>
        <Button tier="secondary" size="sm" onClick={leave}>Exit</Button>
      </header>

      <main id="af-main" className="af-ai-grid" tabIndex={-1}>
        <section className="af-ai-feed" aria-labelledby="af-ai-feed-title">
          <div className={`af-ai-now${current ? ' is-live' : ''}`} role="status">
            <div className="af-ai-now-title">{nowTitle}</div>
            <div className="af-ai-now-sub">
              <span>{nowSub}</span>
              {current && <span className="af-tabular">{formatElapsedClock(Math.max(0, now - Date.parse(current.started_at) - serverOffsetMs))}</span>}
            </div>
          </div>

          <div className="af-ai-feed-head">
            <h2 id="af-ai-feed-title">Steps</h2>
            {failedCount > 0 && <span className="af-ai-muted">{formatCount(failedCount)} failed</span>}
          </div>
          {status === 'stale' && <Callout tone="warning" compact>Couldn&apos;t reach the server. Trying again.</Callout>}
          {status === 'error' && <Callout tone="danger" compact>Couldn&apos;t load the assistant&apos;s steps. Trying again.</Callout>}
          {status === 'ready' && events.length === 0 && (
            <EmptyState
              title="No assistant has used the framework yet"
              description="Connect Claude Code or another assistant to the MCP server. Every step it takes then shows here as it happens."
              action={<a className="af-ui-btn af-ui-btn--secondary af-ui-btn--sm" href="#/docs/assistants/connect-claude-code">How to connect an assistant</a>}
            />
          )}
          <ol className="af-ai-list">
            {groups.map((g) => <FeedRow key={g.event.id} group={g} offsetMs={serverOffsetMs} />)}
          </ol>
          {hasOlder && (
            <Button tier="link" size="sm" disabled={loadingOlder} onClick={loadOlder}>
              {loadingOlder ? 'Loading\u2026' : 'Show older steps'}
            </Button>
          )}
        </section>

        <aside className="af-ai-side" aria-label="Scans and results">
          {target && (
            <section>
              <div className="af-ai-feed-head">
                <h2 className="af-ai-target"><span className="af-type-tag">{target.type}</span><span className="af-mono">{target.scope_target}</span></h2>
                <Button tier="link" size="sm" onClick={() => { onSelectTarget?.(target.id); leave(); }}>Open target</Button>
              </div>
              <MetricGrid metrics={metrics} className="af-ai-metrics" />
            </section>
          )}

          <section>
            <div className="af-ai-feed-head">
              <h2>Running scans</h2>
              {running.length > 0 && <span className="af-ai-muted">{formatCount(running.length)}</span>}
            </div>
            {runningJobs.length === 0 && <p className="af-act-none">Nothing is running.</p>}
            {runningJobs.map((job) => (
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
          </section>

          <section>
            <div className="af-ai-feed-head">
              <h2>Just finished</h2>
              <a className="af-ui-btn af-ui-btn--link af-ui-btn--sm" href="#/activity">All history</a>
            </div>
            {finishedJobs.length === 0 && <p className="af-act-none">Nothing finished in the last 10 minutes.</p>}
            {finishedJobs.map((job) => (
              <div key={job.id} className="af-ai-done">
                <span className="af-ai-done-name">
                  {job.displayTitle}
                  {job.scopeTargetLabel && <span className="af-mono af-act-target">{job.scopeTargetLabel}</span>}
                </span>
                <span className="af-ai-muted">{job.resultSummary || ''}</span>
                <StatusPill status={job.status} />
                <TimeAgo value={job.finishedAt} className="af-ai-muted" />
              </div>
            ))}
          </section>
        </aside>
      </main>
    </div>
  );
}
