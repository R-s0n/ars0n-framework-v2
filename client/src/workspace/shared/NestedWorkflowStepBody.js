import React, { useCallback, useEffect, useMemo, useState } from 'react';
import {
  Button,
  ErrorBanner,
  LoadingState,
  NestedLayersIcon,
  SegmentedBar,
} from '../../components/ui';
import { showToast } from '../../components/ui/ToastProvider';
import { formatCount, matchesQuery } from '../../utils/formatters';
import { getLessonText } from '../../data/lessonText';
import { displayIndex } from '../sections/derive';
import { useOptionalTargetProgress } from '../useTargetProgress';
import ServerPicker, { ServerPickerTools } from './ServerPicker';
import { CLUE_CHIPS, hasClue, matchesServer, readView, saveView, sortServers } from './serverPickerHelpers';

function freshRankOf(row) {
  if (row?.tag === 'new') return 0;
  if (row?.tag === 'back') return 1;
  return 2;
}

function sortNewFirst(list) {
  return [...list].sort((a, b) => freshRankOf(a) - freshRankOf(b));
}

function filterItems(items, filter, searchQuery) {
  let out = items;
  if (filter === 'gone') {
    out = out.filter((it) => Boolean(it.gone));
  } else {
    out = out.filter((it) => !it.gone);
    if (filter === 'not_added') out = out.filter((it) => !it.left_out && it.status === 'not_added');
    else if (filter === 'in_progress') {
      out = out.filter(
        (it) =>
          !it.left_out &&
          (it.status === 'running' || it.status === 'in_progress' || it.status === 'not_started')
      );
    } else if (filter === 'finished') out = out.filter((it) => !it.left_out && it.status === 'finished');
    else if (filter === 'left_out') out = out.filter((it) => Boolean(it.left_out));
    else if (filter.startsWith('clue:')) {
      out = out.filter((it) => !it.left_out && hasClue(it, filter.slice('clue:'.length)));
    }
  }

  if (searchQuery && searchQuery.trim()) {
    out = out.filter((it) =>
      it.server ? matchesServer(it, searchQuery) : matchesQuery(`${it.name || ''} ${it.next_lesson?.title || ''} ${it.linked_to || ''}`, searchQuery)
    );
  }
  return out;
}

function summarizeRowMeta(row, isWildcard) {
  const parts = [];
  if (isWildcard) {
    if (typeof row.counts?.subdomains === 'number') {
      parts.push(`${formatCount(row.counts.subdomains)} subdomains`);
    }
    if (typeof row.counts?.live_servers === 'number') {
      parts.push(`${formatCount(row.counts.live_servers)} live servers`);
    }
    if (typeof row.counts?.findings === 'number' && row.counts.findings > 0) {
      parts.push(`${formatCount(row.counts.findings)} findings`);
    }
  } else {
    if (typeof row.counts?.endpoints === 'number') {
      parts.push(`${formatCount(row.counts.endpoints)} endpoints`);
    }
    if (typeof row.counts?.attack_vectors === 'number') {
      parts.push(`${formatCount(row.counts.attack_vectors)} vectors`);
    }
    if (typeof row.counts?.findings === 'number' && row.counts.findings > 0) {
      parts.push(`${formatCount(row.counts.findings)} findings`);
    }
  }
  if (row.linked_to) {
    parts.push(`Linked to ${row.linked_to}`);
  }
  if (parts.length === 0) {
    return isWildcard ? 'Root domain' : 'Live web server';
  }
  return parts.join(' \u00b7 ');
}

// How far a row is, in words, and what its button does.
function rowStateOf(row) {
  const isLeftOut = Boolean(row.left_out);
  const isFinished = !isLeftOut && (row.status === 'finished' || (row.lessons_total > 0 && row.lessons_done === row.lessons_total));
  const isStarted = !isLeftOut && !isFinished && ((Number(row.percent) || 0) > 0 || row.status === 'running' || row.status === 'in_progress');
  const pct = Number(row.percent) || 0;

  let nowText = 'Not started';
  let nowClass = 'af-nested-row-now';
  if (isLeftOut) {
    nowText = 'Left out';
  } else if (isFinished) {
    nowText = 'Finished';
    nowClass += ' is-done';
  } else if (isStarted && row.next_lesson?.title) {
    nowText = `Next: ${row.next_lesson.title}`;
    nowClass += ' is-active';
  } else if (row.status === 'running') {
    nowText = 'Running';
    nowClass += ' is-active';
  }
  return { isLeftOut, pct, nowText, nowClass, actionLabel: isFinished ? 'Review' : isStarted ? 'Continue' : 'Start' };
}

/**
 * Shared nested workflow page (BUILD.md section 5):
 * Big stacked header box, segmented target bar, target progress rows with Start/Continue/Review,
 * single and multi-row Leave out / Bring back, plus filters, search, Add, and Auto scan.
 * Web servers that were looked at get the server picker instead of plain rows.
 */
export default function NestedWorkflowStepBody({
  ws = {},
  section = null,
  childType = 'Wildcard',
  sectionId = '',
  workflowId = null,
}) {
  const progressCtx = useOptionalTargetProgress();
  const parentProgress = progressCtx?.progress || ws?.targetProgress || null;

  const parentId = ws?.activeTarget?.id || null;
  const parentType = ws?.activeTarget?.type || '';
  const parentWfKey = parentType ? parentType.toLowerCase() : '';
  const resolvedSectionId =
    sectionId ||
    section?.id ||
    ws?.route?.sectionId ||
    (childType === 'Wildcard' ? 'wildcard-workflow' : 'url-workflow');
  const stepKey = parentWfKey ? `${parentWfKey}/${resolvedSectionId}` : '';

  const [items, setItems] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);
  const [filter, setFilter] = useState('all');
  const [searchQuery, setSearchQuery] = useState('');
  const [selectedKeys, setSelectedKeys] = useState(() => new Set());
  const [busyBatch, setBusyBatch] = useState(false);
  const [busyRowKey, setBusyRowKey] = useState(null);
  const [sort, setSort] = useState('clues');
  const [view, setView] = useState(readView);

  const isWildcard = childType === 'Wildcard';
  const pluralNoun = isWildcard ? 'wildcard targets' : 'URL targets';
  const itemKeyFor = (row) => row.item_key || row.name;

  const loadChildren = useCallback(async () => {
    if (!parentId) {
      setItems([]);
      setLoading(false);
      return;
    }
    setLoading(true);
    setError(null);
    try {
      const res = await fetch(
        `/api/scopetarget/${encodeURIComponent(parentId)}/children?type=${encodeURIComponent(childType)}`
      );
      if (!res.ok) {
        const text = await res.text().catch(() => '');
        throw new Error(text || `Failed to load ${pluralNoun} (${res.status})`);
      }
      const data = await res.json();
      const list = Array.isArray(data?.items) ? data.items : [];
      setItems(list);
      if (typeof ws.setSectionChildTargets === 'function' && parentWfKey && resolvedSectionId) {
        ws.setSectionChildTargets(`${parentWfKey}/${resolvedSectionId}`, list);
      }
    } catch (err) {
      setError(err?.message || `Failed to load ${pluralNoun}.`);
    } finally {
      setLoading(false);
    }
  }, [parentId, childType, pluralNoun, ws.setSectionChildTargets, parentWfKey, resolvedSectionId]);

  useEffect(() => {
    setSelectedKeys(new Set());
    setItems([]);
    loadChildren();
  }, [loadChildren]);

  const counts = useMemo(() => {
    let all = 0;
    let notAdded = 0;
    let inProgress = 0;
    let finished = 0;
    let leftOut = 0;
    let gone = 0;
    for (const it of items) {
      if (it.gone) {
        gone += 1;
        continue;
      }
      all += 1;
      if (it.left_out) {
        leftOut += 1;
        continue;
      }
      if (it.status === 'not_added') notAdded += 1;
      else if (it.status === 'finished') finished += 1;
      else inProgress += 1;
    }
    return { all, notAdded, inProgress, finished, leftOut, gone };
  }, [items]);

  const picksServers = !isWildcard && items.some((it) => it.server);
  const clueChips = useMemo(
    () => (picksServers
      ? CLUE_CHIPS.map((c) => ({ ...c, filter: `clue:${c.id}`, count: filterItems(items, `clue:${c.id}`, '').length }))
          .filter((c) => c.count > 0)
      : []),
    [items, picksServers]
  );
  // A chip can go away while it is on, for example when its last server is left out.
  const activeFilter =
    (filter.startsWith('clue:') && !clueChips.some((c) => c.filter === filter)) ||
    (filter === 'gone' && counts.gone === 0)
      ? 'all'
      : filter;

  const visibleItems = useMemo(() => {
    const found = filterItems(items, activeFilter, searchQuery);
    const ordered = picksServers ? sortServers(found, sort) : found;
    return activeFilter === 'gone' ? ordered : sortNewFirst(ordered);
  }, [items, activeFilter, searchQuery, picksServers, sort]);

  const visibleGoneItems = useMemo(() => {
    if (activeFilter === 'gone' || counts.gone === 0) return [];
    return filterItems(items, 'gone', searchQuery);
  }, [items, activeFilter, counts.gone, searchQuery]);

  const addedTargetIds = useMemo(
    () => items.filter((it) => it.target_id && !it.left_out && !it.gone).map((it) => it.target_id),
    [items]
  );
  const notAddedNames = useMemo(
    () => items.filter((it) => it.status === 'not_added' && !it.left_out && !it.gone).map((it) => it.name),
    [items]
  );

  const lessonProgress = useMemo(
    () => (parentProgress?.lessons || []).find((l) => l.path === resolvedSectionId) || null,
    [parentProgress, resolvedSectionId]
  );

  const activeWorkflow = ws?.activeWorkflowDef || null;
  const secIdx = section && activeWorkflow ? displayIndex(section, activeWorkflow) : '';
  const parentWfTitle =
    parentWfKey === 'company'
      ? 'Company workflow'
      : parentWfKey === 'wildcard'
        ? 'Wildcard workflow'
        : 'Workflow';
  const lessonTitle = section?.title || (isWildcard ? 'Wildcard workflow' : 'URL workflow');
  const lessonCopy = getLessonText(parentWfKey, resolvedSectionId);
  const heroPct = lessonProgress ? lessonProgress.percent : 0;
  const heroFound = lessonProgress?.nested?.found ?? counts.all;
  const heroLeftOut = lessonProgress?.nested?.left_out ?? counts.leftOut;
  const heroFinished = lessonProgress?.nested?.finished ?? counts.finished;
  const heroCounted = Math.max(0, heroFound - heroLeftOut);
  const heroSegments = useMemo(() => {
    if (Array.isArray(lessonProgress?.nested?.percents) && lessonProgress.nested.percents.length > 0) {
      return lessonProgress.nested.percents.map((p) => ({ w: p }));
    }
    const active = items.filter((it) => !it.left_out && !it.gone);
    if (active.length > 0 && active.length <= 40) {
      return active.map((it) => ({ w: Number(it.percent) || 0 }));
    }
    return null;
  }, [lessonProgress, items]);

  const changeView = (next, { remember = true } = {}) => {
    setView(next);
    if (remember) saveView(next);
  };

  const addChildren = async (values) => {
    if (!parentId || !values.length) return null;
    const payload = { type: childType, values };
    if (workflowId) payload.workflow_id = workflowId;
    const res = await fetch(`/api/scopetarget/${encodeURIComponent(parentId)}/children`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    });
    if (!res.ok) {
      const txt = await res.text().catch(() => '');
      throw new Error(txt || `Request failed (${res.status})`);
    }
    const data = await res.json();
    await ws.fetchScopeTargets?.();
    progressCtx?.invalidateSectionChildren?.(parentId, childType);
    await loadChildren();
    ws.refreshTargetData?.();
    await progressCtx?.reload?.();
    return data;
  };

  const handleBatchAdd = async () => {
    if (busyBatch || notAddedNames.length === 0) return;
    setBusyBatch(true);
    try {
      const slice = notAddedNames.slice(0, 500);
      const data = await addChildren(slice);
      const createdCount = data?.created?.length || 0;
      const reusedCount = data?.reused?.length || 0;
      const countLabel = (n) =>
        `${formatCount(n)} ${n === 1 ? (isWildcard ? 'wildcard target' : 'URL target') : pluralNoun}`;
      showToast({
        variant: 'success',
        title: createdCount > 0 || reusedCount === 0 ? `Added ${countLabel(createdCount)}` : `${countLabel(reusedCount)} already added`,
        message: createdCount > 0 && reusedCount > 0 ? `${countLabel(reusedCount)} were already added.` : undefined,
      });
    } catch (err) {
      showToast({ variant: 'danger', title: err?.message || `Failed to add ${pluralNoun}` });
    } finally {
      setBusyBatch(false);
    }
  };

  // Start adds the target if it isn't one yet, then opens it directly.
  const handleStartOrOpenRow = async (row) => {
    if (!row?.name || busyRowKey) return;
    const rk = itemKeyFor(row);
    setBusyRowKey(rk);
    try {
      let targetId = row.target_id || null;
      let address = row.name;
      if (!targetId || !row.linked) {
        try {
          const data = await addChildren([row.name]);
          const created = (data?.items || data?.targets || []).find(
            (t) =>
              t?.id &&
              (String(t.scope_target || '').toLowerCase() === String(row.name).toLowerCase() ||
                data?.created?.includes(t.id) ||
                data?.reused?.includes(t.id))
          );
          if (created?.id) {
            targetId = created.id;
            // A server that has a name of its own is added under that name, not under its IP address.
            address = created.scope_target || row.name;
          } else if (Array.isArray(data?.created) && data.created.length > 0) targetId = data.created[0];
          else if (Array.isArray(data?.reused) && data.reused.length > 0) {
            targetId = data.reused[0];
            showToast({
              variant: 'info',
              title: `${row.name} was already added`,
            });
          }
        } catch (err) {
          if (!targetId) {
            showToast({ variant: 'danger', title: err?.message || `Failed to add ${row.name}` });
            return;
          }
        }
      }
      if (!targetId) return;
      const freshList = Array.isArray(ws.scopeTargets) ? ws.scopeTargets : [];
      const found = freshList.find((t) => t.id === targetId) || {
        id: targetId,
        type: childType,
        scope_target: address,
        parent_id: parentId,
        workflow_id: row.workflow_id || null,
      };
      ws.selectTarget?.(found);
    } finally {
      setBusyRowKey(null);
    }
  };

  const applyLeaveOutState = async (rowsToUpdate, leaveOut) => {
    if (!parentId || !stepKey || rowsToUpdate.length === 0) return;
    const setMark = progressCtx?.setMark || ws?.setProgressMark;
    if (typeof setMark !== 'function') return;
    setBusyBatch(true);
    try {
      for (const row of rowsToUpdate) {
        await setMark({
          step: stepKey,
          item: itemKeyFor(row),
          state: leaveOut ? 'skipped' : '',
        });
      }
      setSelectedKeys(new Set());
      progressCtx?.invalidateSectionChildren?.(parentId, childType);
      await loadChildren();
    } catch (err) {
      showToast({
        variant: 'danger',
        title: err?.message || 'Could not update target state',
      });
    } finally {
      setBusyBatch(false);
    }
  };

  const toggleSelectRow = (rk) => {
    setSelectedKeys((prev) => {
      const next = new Set(prev);
      if (next.has(rk)) next.delete(rk);
      else next.add(rk);
      return next;
    });
  };

  const selectedRows = useMemo(
    () => items.filter((it) => selectedKeys.has(itemKeyFor(it))),
    [items, selectedKeys]
  );

  const firstUnfinishedKey = useMemo(() => {
    const first = visibleItems.find((it) => !it.left_out && it.status !== 'finished');
    return first ? itemKeyFor(first) : null;
  }, [visibleItems]);

  const handleAutoScanTargets = () => {
    if (!isWildcard || addedTargetIds.length === 0) return;
    if (typeof ws.openGlobalScansWithTargets === 'function') {
      ws.openGlobalScansWithTargets(addedTargetIds);
    } else if (typeof ws.navigate === 'function') {
      ws.navigate('#/global-scans');
    }
  };

  const overviewHref =
    typeof ws.hrefForSection === 'function'
      ? ws.hrefForSection('overview')
      : `#/${parentWfKey}/overview`;
  // Only the port scan of a Company finds servers that have nothing but an IP address.
  const metadataHref =
    typeof ws.hrefForSection === 'function'
      ? ws.hrefForSection('live-web-servers')
      : '#/company/live-web-servers';
  const nothingCaptured = !isWildcard && parentWfKey === 'company' && items.length > 0 && !picksServers;

  return (
    <div className="af-nested-pane">
      <section className="af-nested-hero" aria-label={lessonTitle}>
        <div className="af-nested-hero-crumb">
          <a href={overviewHref} className="af-inline-link">
            {parentWfTitle}
          </a>
          {secIdx && (
            <>
              <span aria-hidden="true">/</span>
              <span>{secIdx}</span>
            </>
          )}
        </div>

        <div className="af-nested-hero-top">
          <div className="af-nested-hero-copy">
            <span className="af-nested-hero-kicker">
              <NestedLayersIcon size={18} />
              <span>A whole workflow inside this one</span>
            </span>
            <h1 id="af-section-title" className="af-nested-hero-title" tabIndex={-1}>
              {lessonTitle}
            </h1>
            <p className="af-nested-hero-why">
              {lessonCopy?.why || section?.summary || ''}
            </p>
          </div>
          <div className="af-nested-hero-stat">
            <b className="af-nested-hero-pct">{`${heroPct}%`}</b>
            <span className="af-nested-hero-count">
              {`${formatCount(heroFinished)} of ${formatCount(heroCounted)} finished`}
              {heroLeftOut > 0 ? ` (${formatCount(heroLeftOut)} left out)` : ''}
            </span>
          </div>
        </div>

        <SegmentedBar
          tone="nested"
          segments={heroSegments}
          percent={heroPct}
          label={`${heroFinished} of ${heroCounted} finished`}
        />
      </section>

      <div className={`af-nested-toolbar${picksServers ? ' is-servers' : ''}`}>
        <div className="af-nested-chips" role="tablist" aria-label="Filter child targets">
          <button
            type="button"
            role="tab"
            aria-selected={activeFilter === 'all'}
            className={`af-chip${activeFilter === 'all' ? ' is-active' : ''}`}
            onClick={() => setFilter('all')}
          >
            <span>All</span>{' '}
            <span className="af-chip-count">{formatCount(counts.all)}</span>
          </button>
          {clueChips.map((c) => (
            <button
              key={c.id}
              type="button"
              role="tab"
              aria-selected={activeFilter === c.filter}
              className={`af-chip${activeFilter === c.filter ? ' is-active' : ''}`}
              onClick={() => setFilter(c.filter)}
            >
              <span>{c.label}</span>{' '}
              <span className="af-chip-count">{formatCount(c.count)}</span>
            </button>
          ))}
          <button
            type="button"
            role="tab"
            aria-selected={activeFilter === 'not_added'}
            className={`af-chip${activeFilter === 'not_added' ? ' is-active' : ''}`}
            onClick={() => setFilter('not_added')}
          >
            <span>Not added</span>{' '}
            <span className="af-chip-count">{formatCount(counts.notAdded)}</span>
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={activeFilter === 'in_progress'}
            className={`af-chip${activeFilter === 'in_progress' ? ' is-active' : ''}`}
            onClick={() => setFilter('in_progress')}
          >
            <span>In progress</span>{' '}
            <span className="af-chip-count">{formatCount(counts.inProgress)}</span>
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={activeFilter === 'finished'}
            className={`af-chip${activeFilter === 'finished' ? ' is-active' : ''}`}
            onClick={() => setFilter('finished')}
          >
            <span>Finished</span>{' '}
            <span className="af-chip-count">{formatCount(counts.finished)}</span>
          </button>
          {counts.leftOut > 0 && (
            <button
              type="button"
              role="tab"
              aria-selected={activeFilter === 'left_out'}
              className={`af-chip${activeFilter === 'left_out' ? ' is-active' : ''}`}
              onClick={() => setFilter('left_out')}
            >
              <span>Left out</span>{' '}
              <span className="af-chip-count">{formatCount(counts.leftOut)}</span>
            </button>
          )}
          {counts.gone > 0 && (
            <button
              type="button"
              role="tab"
              aria-selected={activeFilter === 'gone'}
              className={`af-chip${activeFilter === 'gone' ? ' is-active' : ''}`}
              onClick={() => setFilter('gone')}
            >
              <span>Gone</span>{' '}
              <span className="af-chip-count">{formatCount(counts.gone)}</span>
            </button>
          )}
        </div>

        <div className="af-nested-actions">
          {isWildcard && addedTargetIds.length > 0 && (
            <Button tier="secondary" size="lg" onClick={handleAutoScanTargets}>
              Auto scan these targets
            </Button>
          )}
          {counts.notAdded > 0 && (
            <Button
              tier="secondary"
              size="lg"
              busy={busyBatch}
              busyLabel="Adding…"
              onClick={handleBatchAdd}
            >
              {`Add ${formatCount(Math.min(counts.notAdded, 500))} ${counts.notAdded === 1 ? (isWildcard ? 'wildcard target' : 'URL target') : pluralNoun}`}
            </Button>
          )}
        </div>
      </div>

      <div className="af-nested-search-bar">
        <input
          type="search"
          className="af-input af-nested-search-input"
          aria-label={`Search ${pluralNoun}`}
          placeholder={picksServers ? 'Name, IP or clue' : `Filter ${pluralNoun}`}
          value={searchQuery}
          onChange={(e) => setSearchQuery(e.target.value)}
        />
        {picksServers && (
          <ServerPickerTools sort={sort} onSort={setSort} view={view} onView={changeView} />
        )}
        {selectedRows.length > 0 && (
          <div className="af-nested-bulk-bar">
            <span>{`${selectedRows.length} selected`}</span>
            <div className="af-nested-row-actions">
              {selectedRows.some((r) => !r.left_out) && (
                <Button
                  tier="secondary"
                  size="sm"
                  disabled={busyBatch}
                  onClick={() => applyLeaveOutState(selectedRows.filter((r) => !r.left_out), true)}
                >
                  Leave out
                </Button>
              )}
              {selectedRows.some((r) => r.left_out) && (
                <Button
                  tier="secondary"
                  size="sm"
                  disabled={busyBatch}
                  onClick={() => applyLeaveOutState(selectedRows.filter((r) => r.left_out), false)}
                >
                  Bring back
                </Button>
              )}
              <Button tier="link" size="sm" onClick={() => setSelectedKeys(new Set())}>
                Clear
              </Button>
            </div>
          </div>
        )}
      </div>

      {error && <ErrorBanner error={error} onRetry={loadChildren} />}

      {nothingCaptured && (
        <p className="af-nested-note">
          Run <a className="af-inline-link" href={metadataHref}>Capture metadata</a> to see names, pictures and clues here.
        </p>
      )}

      {loading && !picksServers ? (
        <LoadingState message={`Loading ${pluralNoun}…`} />
      ) : visibleItems.length === 0 ? (
        <div className="af-nested-empty">
          {items.length === 0
            ? `No ${pluralNoun} found yet.`
            : picksServers
              ? 'No server matches. Try fewer letters or another filter.'
              : 'No targets match this filter.'}
        </div>
      ) : picksServers ? (
        <ServerPicker
          rows={visibleItems}
          allRows={items}
          view={view}
          onView={changeView}
          keyOf={itemKeyFor}
          stateOf={rowStateOf}
          checkedKeys={selectedKeys}
          onToggleCheck={toggleSelectRow}
          busyKey={busyRowKey}
          disabled={busyBatch}
          onOpen={handleStartOrOpenRow}
          onLeaveOut={(row, leaveOut) => applyLeaveOutState([row], leaveOut)}
        />
      ) : (
        <div className="af-nested-list" role="list" aria-label={pluralNoun}>
          {visibleItems.map((row) => {
            const rk = itemKeyFor(row);
            const { isLeftOut, pct, nowText, nowClass, actionLabel } = rowStateOf(row);
            const isFirstHot = rk === firstUnfinishedKey;
            const rowBusy = busyRowKey === rk;

            return (
              <div
                key={rk}
                role="listitem"
                className={`af-nested-row${isLeftOut ? ' is-left-out' : ''}`}
              >
                <input
                  type="checkbox"
                  className="af-nested-row-check"
                  aria-label={`Select ${row.name}`}
                  checked={selectedKeys.has(rk)}
                  onChange={() => toggleSelectRow(rk)}
                />
                <div className="af-nested-row-id">
                  <span className="af-nested-row-name">
                    {(row.tag === 'new' || row.tag === 'back' || row.gone) && (
                      <>
                        <span
                          className={`af-fresh-tag af-fresh-tag--${row.gone ? 'gone' : row.tag}`}
                        >
                          {row.gone ? 'Gone' : row.tag === 'new' ? 'New' : 'Back'}
                        </span>{' '}
                      </>
                    )}
                    {row.name}
                  </span>
                  <span className="af-nested-row-meta">
                    {row.gone
                      ? 'Not in the newest scan. Workflow, notes and results are kept.'
                      : summarizeRowMeta(row, isWildcard)}
                  </span>
                </div>
                <span className={nowClass}>{row.gone ? 'Gone' : nowText}</span>
                <div className="af-nested-row-prog">
                  <SegmentedBar size="sm" percent={isLeftOut ? 0 : pct} />
                  <span className="af-nested-row-pct">{isLeftOut ? '-' : `${pct}%`}</span>
                </div>
                <div className="af-nested-row-actions">
                  {!row.gone && (
                    <Button
                      tier="link"
                      size="sm"
                      disabled={busyBatch || rowBusy}
                      onClick={() => applyLeaveOutState([row], !isLeftOut)}
                    >
                      {isLeftOut ? 'Bring back' : 'Leave out'}
                    </Button>
                  )}
                  {!isLeftOut && (!row.gone || row.target_id) && (
                    <Button
                      tier={isFirstHot && !row.gone ? 'primary' : 'secondary'}
                      size="md"
                      busy={rowBusy}
                      busyLabel="Opening…"
                      onClick={() => handleStartOrOpenRow(row)}
                    >
                      {row.gone ? 'Open' : actionLabel}
                    </Button>
                  )}
                </div>
              </div>
            );
          })}
        </div>
      )}

      {visibleGoneItems.length > 0 && (
        <details className="af-nested-gone-details" data-testid="nested-gone-group">
          <summary className="af-nested-gone-summary">
            <span>{`Not there any more (${formatCount(visibleGoneItems.length)})`}</span>
            <i className="bi bi-chevron-down" aria-hidden="true" />
          </summary>
          <div className="af-nested-list" role="list" aria-label="Not there any more">
            {visibleGoneItems.map((row) => {
              const rk = itemKeyFor(row);
              const { pct } = rowStateOf(row);
              const rowBusy = busyRowKey === rk;
              return (
                <div key={rk} role="listitem" className="af-nested-row is-left-out">
                  <div className="af-nested-row-id">
                    <span className="af-nested-row-name">
                      <span className="af-fresh-tag af-fresh-tag--gone">Gone</span>{' '}
                      {row.name}
                    </span>
                    <span className="af-nested-row-meta">
                      {row.target_id
                        ? 'Your workflow, notes and results are kept. It no longer counts toward your percentage.'
                        : 'Not in the newest scan.'}
                    </span>
                  </div>
                  <div className="af-nested-row-prog">
                    <SegmentedBar size="sm" percent={pct} />
                    <span className="af-nested-row-pct">{row.target_id ? `${pct}%` : '-'}</span>
                  </div>
                  <div className="af-nested-row-actions">
                    {row.target_id && (
                      <Button
                        tier="secondary"
                        size="md"
                        busy={rowBusy}
                        busyLabel="Opening…"
                        onClick={() => handleStartOrOpenRow(row)}
                      >
                        Open
                      </Button>
                    )}
                  </div>
                </div>
              );
            })}
          </div>
        </details>
      )}
    </div>
  );
}
