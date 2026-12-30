import React, { useEffect, useMemo, useState, useSyncExternalStore } from 'react';
import {
  Button,
  Callout,
  CategoryIcon,
  InlineConfirm,
  ProgressRing,
  SegmentedBar,
  showToast,
} from '../../components/ui';
import Pager from '../../shell/Pager';
import AssetHistoryChart from './AssetHistoryChart';
import { cluesOf, titleWithPort } from '../shared/serverPickerHelpers';
import { formatFreshDate } from '../../utils/freshDates';
import {
  LESSON_CATEGORY_LIST,
  LESSON_CATEGORY_ORDER,
  categoryInfo,
  categoryName,
  defaultCategoryForBase,
} from '../../data/categories';
import { doneHeroCopy, formatRecommendation } from '../../data/recommendationText';
import { useScanStoreContext } from '../../scan/ScanStateProvider';
import { useScanActions, useScanActivity } from '../../scan/useScanState';
import { useNow } from '../../scan/useNow';
import { partialTitle } from '../../scan/unprovenRun';
import { TOOL_NAMES } from '../../data/toolNames';
import { getLessonText } from '../../data/lessonText';
import { countOf, formatCount, formatElapsedClock } from '../../utils/formatters';
import { useWorkspace } from '../WorkspaceContext';
import { useOptionalTargetProgress } from '../useTargetProgress';
import { dataKeyMeta } from '../sections/dataKeys';
import {
  displayIndex,
  getWorkflow,
  headlineOf,
  isChosen,
  orderSections,
  toolPlacements,
} from '../sections';

const noopSubscribe = () => () => {};

function useStoreVersion(store) {
  return useSyncExternalStore(
    store ? store.subscribe : noopSubscribe,
    () => (store ? store.getVersion() : 0),
    () => 0
  );
}

function workflowSubtitle(wfKey, count) {
  const n = `${count} ${count === 1 ? 'lesson' : 'lessons'}`;
  const verb = count === 1 ? 'takes' : 'take';
  if (wfKey === 'company') {
    return `Company workflow. ${n} that ${verb} you from a company name to findings.`;
  }
  if (wfKey === 'wildcard') {
    return `Wildcard workflow. ${n} that ${verb} you from a wildcard domain to live apps and findings.`;
  }
  if (wfKey === 'url') {
    return `URL workflow. ${n} that ${verb} you from one web application to tested findings.`;
  }
  return `${n} in this workflow.`;
}

function childNounFor(childType, count) {
  const isWildcard = String(childType || '').toLowerCase() === 'wildcard';
  if (isWildcard) return count === 1 ? 'root domain' : 'root domains';
  return count === 1 ? 'web server' : 'web servers';
}

function RunningJobStrip({ job, nowMs }) {
  const {
    cancel,
    cancelling,
    cancelError,
    confirmCancelOpen,
    confirmConfig,
    confirmCancel,
    dismissConfirm,
  } = useScanActions(job.toolKey);
  const elapsed = job.startedAt ? formatElapsedClock(Math.max(0, nowMs - job.startedAt)) : null;
  const pct =
    job.progress && job.progress.total > 0
      ? Math.min(100, Math.round((job.progress.done / job.progress.total) * 100))
      : null;

  return (
    <div className="af-overview-run-strip">
      <div className="af-overview-run-line">
        <span className="af-overview-run-title">{job.jobLabel || job.name}</span>
        {elapsed && (
          <>
            <span className="af-overview-sep" aria-hidden="true">{'\u00b7'}</span>
            <span className="af-mono">{elapsed}</span>
          </>
        )}
        {job.progressLabel && (
          <>
            <span className="af-overview-sep" aria-hidden="true">{'\u00b7'}</span>
            <span>{job.progressLabel}</span>
          </>
        )}
        {job.currentItem && (
          <span className="af-mono af-overview-run-item" title={job.currentItem}>
            {job.currentItem}
          </span>
        )}
        {job.canCancel && job.status !== 'cancelling' && (
          <span className="af-overview-run-cancel">
            <Button
              tier="link"
              size="sm"
              disabled={cancelling}
              onClick={() => cancel()}
            >
              {cancelling ? 'Cancelling…' : 'Cancel'}
            </Button>
          </span>
        )}
      </div>
      <div
        className={`af-activity-bar${pct === null ? ' is-indeterminate' : ''}${job.status === 'cancelling' || job.status === 'paused' ? ' is-still' : ''}`}
        role="progressbar"
        aria-label={`${job.jobLabel || job.name} progress`}
        aria-valuemin={0}
        aria-valuemax={100}
        aria-valuenow={pct !== null ? pct : undefined}
      >
        <span style={{ width: `${pct !== null ? pct : 30}%` }} />
      </div>
      {job.canCancel && confirmCancelOpen && confirmConfig && (
        <InlineConfirm
          open
          tone="danger"
          title={confirmConfig.title}
          body={confirmConfig.body}
          confirmLabel={`Cancel ${String(confirmConfig.confirmLabel || 'scan').replace(/^Cancel\s+/i, '')}`}
          cancelLabel={confirmConfig.cancelLabel || 'Keep running'}
          pending={cancelling}
          error={cancelError}
          onConfirm={confirmCancel}
          onCancel={dismissConfirm}
        />
      )}
    </div>
  );
}

/**
 * Learning-first workflow Overview pane (BUILD.md section 5):
 * - Left progress card with total percent, segmented lesson bar, and found KPIs (with result links)
 * - Right "Up next" card with Continue button and quiet fallback link when Up next is nested
 * - Running now & Needs attention (only when active), plus Wildcard AutoScanPanel
 * - Lessons list replacing the old pipeline table, with stacked nested boxes
 */
export default function OverviewPane({
  workflow,
  ws: wsProp = null,
  overviewExtra = null,
  needsSetupTools = null,
  needsSetupDetails = null,
  isTurnedOff = null,
}) {
  const ctxWs = useWorkspace();
  const ws = wsProp || ctxWs || {};
  const progressCtx = useOptionalTargetProgress();
  const progress = progressCtx?.progress || ws?.targetProgress || null;
  const store = useScanStoreContext();
  const storeVersion = useStoreVersion(store);
  const { running: activeRunningList } = useScanActivity();
  const [moreOpen, setMoreOpen] = useState(false);
  const [showAllProblems, setShowAllProblems] = useState(false);
  const [freshNewTargets, setFreshNewTargets] = useState([]);
  const [busyNewTargetKey, setBusyNewTargetKey] = useState('');
  const [recommendations, setRecommendations] = useState([]);
  const [recsLoaded, setRecsLoaded] = useState(false);

  const orderedSections = useMemo(
    () => (workflow ? orderSections(workflow.sections || []) : []),
    [workflow]
  );

  const wfKey = workflow?.workflow || '';
  const targetId = ws.activeTarget?.id || null;
  const targetName = ws.activeTarget?.scope_target || 'Overview';
  const isAt100 = Boolean(
    progress && Number(progress.percent) === 100 && Number(progress.lessons_total) > 0
  );

  useEffect(() => {
    if (!targetId || !isAt100 || typeof fetch !== 'function') {
      setRecommendations([]);
      setRecsLoaded(false);
      return undefined;
    }
    let cancelled = false;
    fetch(`/api/scopetarget/${encodeURIComponent(targetId)}/recommendations`)
      .then((res) => (res && res.ok ? res.json() : null))
      .then((data) => {
        if (cancelled) return;
        setRecommendations(Array.isArray(data?.items) ? data.items : []);
        setRecsLoaded(true);
      })
      .catch(() => {
        if (!cancelled) {
          setRecommendations([]);
          setRecsLoaded(true);
        }
      });
    return () => {
      cancelled = true;
    };
  }, [targetId, isAt100, ws.assetRefreshKey]);

  const lessonByPath = useMemo(() => {
    const map = new Map();
    for (const lp of progress?.lessons || []) {
      map.set(lp.path, lp);
    }
    return map;
  }, [progress]);

  // Nested sections that currently have newly discovered or returned targets still open.
  const nestedWithNew = useMemo(() => {
    const list = [];
    for (const lp of progress?.lessons || []) {
      if (lp?.nested?.over === 'targets' && (Number(lp.nested.new) || 0) > 0) {
        list.push({
          sectionId: lp.path,
          childType: lp.nested.child_type || (lp.path === 'wildcard-workflow' ? 'Wildcard' : 'URL'),
          count: Number(lp.nested.new) || 0,
        });
      }
    }
    return list;
  }, [progress]);

  const nestedWithNewSig = nestedWithNew.map((n) => `${n.sectionId}:${n.childType}:${n.count}`).join('|');

  useEffect(() => {
    if (!targetId || nestedWithNew.length === 0 || typeof fetch !== 'function') {
      setFreshNewTargets([]);
      return undefined;
    }
    let cancelled = false;
    Promise.all(
      nestedWithNew.map(async (entry) => {
        try {
          const res = await fetch(
            `/api/scopetarget/${encodeURIComponent(targetId)}/children?type=${encodeURIComponent(entry.childType)}`
          );
          if (!res || !res.ok) return { ...entry, items: [] };
          const data = await res.json();
          const all = Array.isArray(data?.items) ? data.items : [];
          const openNew = all
            .filter(
              (it) =>
                (it.tag === 'new' || it.tag === 'back') &&
                !it.gone &&
                !it.left_out &&
                it.status !== 'finished' &&
                (Number(it.percent) || 0) < 100
            )
            .sort((a, b) => {
              const pa = a.server ? Number(a.server.points) || 0 : -1;
              const pb = b.server ? Number(b.server.points) || 0 : -1;
              if (pa !== pb) return pb - pa;
              return String(a.name || '').localeCompare(String(b.name || ''));
            });
          return { ...entry, items: openNew };
        } catch {
          return { ...entry, items: [] };
        }
      })
    ).then((groups) => {
      if (!cancelled) {
        setFreshNewTargets(groups.filter((g) => g.items.length > 0));
      }
    });
    return () => {
      cancelled = true;
    };
  }, [targetId, nestedWithNewSig, ws.assetRefreshKey]); // eslint-disable-line react-hooks/exhaustive-deps

  const handleOpenNewNestedRow = async (group, row) => {
    if (!targetId || !row?.name || busyNewTargetKey) return;
    const rk = `${group.childType}:${row.item_key || row.name}`;
    setBusyNewTargetKey(rk);
    try {
      let childId = row.target_id || null;
      let address = row.name;
      if (!childId || !row.linked) {
        const res = await fetch(`/api/scopetarget/${encodeURIComponent(targetId)}/children`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ type: group.childType, values: [row.name] }),
        });
        if (!res.ok) {
          const msg = await res.text().catch(() => '');
          throw new Error(msg || `Could not add ${row.name}`);
        }
        const data = await res.json();
        await ws.fetchScopeTargets?.();
        const created = (data?.items || data?.targets || []).find((t) => t?.id);
        if (created?.id) {
          childId = created.id;
          address = created.scope_target || row.name;
        } else if (Array.isArray(data?.created) && data.created.length > 0) {
          childId = data.created[0];
        } else if (Array.isArray(data?.reused) && data.reused.length > 0) {
          childId = data.reused[0];
        }
      }
      if (!childId) return;
      const found = (ws.scopeTargets || []).find((t) => t.id === childId) || {
        id: childId,
        type: group.childType,
        scope_target: address,
        parent_id: targetId,
      };
      ws.selectTarget?.(found);
    } catch (err) {
      showToast({ variant: 'danger', title: err?.message || `Could not open ${row.name}` });
    } finally {
      setBusyNewTargetKey('');
    }
  };

  const targetRunningJobs = useMemo(
    () =>
      (activeRunningList || []).filter(
        (j) =>
          j.sectionKey &&
          j.sectionKey.startsWith(`${wfKey}/`) &&
          (!targetId || !j.targetId || j.targetId === targetId)
      ),
    [activeRunningList, wfKey, targetId]
  );

  const nowMs = useNow('second', targetRunningJobs.length > 0);

  const problems = useMemo(() => {
    void storeVersion;
    if (!workflow) return [];
    const failedItems = [];
    const partialItems = [];
    const setupItems = [];
    const offCheck = (k) => typeof isTurnedOff === 'function' && Boolean(isTurnedOff(k));
    const setupSet = needsSetupTools || ws?.needsSetupTools || null;
    const detailMap = needsSetupDetails || ws?.needsSetupDetails || {};

    for (const sec of orderedSections) {
      const secHref = `#/${wfKey}/${sec.id}`;
      const secKey = `${wfKey}/${sec.id}`;

      for (const job of sec.jobs || []) {
        if (offCheck(job.key) || sec.offTools?.has(job.key) || typeof job.busy === 'function' || !store) continue;
        const snap = store.get(job.key);
        if (!snap) continue;
        if (snap.sectionKey && snap.sectionKey !== secKey && job.sectionFor) continue;
        const label = snap.jobLabel || snap.name || TOOL_NAMES[job.key]?.name || job.key;
        if (snap.status === 'failed') {
          const reason = snap.error?.summary || `${label} stopped with an error.`;
          failedItems.push({
            id: `fail:${sec.id}:${job.key}`,
            tone: 'danger',
            sectionId: sec.id,
            sectionTitle: sec.title,
            sectionHref: secHref,
            text: `${label} failed: ${reason}`,
          });
        } else if (snap.status === 'partial') {
          const reason = snap.partialReason || 'part of the scan failed.';
          partialItems.push({
            id: `partial:${sec.id}:${job.key}`,
            tone: 'warning',
            sectionId: sec.id,
            sectionTitle: sec.title,
            sectionHref: secHref,
            text: `${partialTitle(label, snap.statusLabel)}: ${reason}`,
          });
        }
      }

      if (setupSet && setupSet.size > 0) {
        for (const p of toolPlacements(sec)) {
          if (!p.tool || offCheck(p.tool) || !setupSet.has(p.tool)) continue;
          const snap = store ? store.get(p.tool) : null;
          if (!isChosen(p, ws || {}, snap)) continue;
          const label = TOOL_NAMES[p.tool]?.name || p.name || p.tool;
          const detail = detailMap[p.tool] || {};
          const reasonText = detail.text || 'Needs setup before running.';
          setupItems.push({
            id: `setup:${sec.id}:${p.tool}`,
            tone: 'warning',
            sectionId: sec.id,
            sectionTitle: sec.title,
            sectionHref: secHref,
            text: `${label} needs setup: ${reasonText}`,
            action: detail.action || null,
          });
        }
      }
    }

    return [...failedItems, ...partialItems, ...setupItems];
  }, [workflow, orderedSections, wfKey, ws, store, storeVersion, needsSetupTools, needsSetupDetails, isTurnedOff]);

  if (!workflow) return null;

  const sectionById = new Map(orderedSections.map((s) => [s.id, s]));
  const builtinWorkflow = getWorkflow(wfKey);
  const builtinSectionById = new Map((builtinWorkflow?.sections || []).map((s) => [s.id, s]));
  const hrefFor = (secId) =>
    typeof ws.hrefForSection === 'function' ? ws.hrefForSection(secId) : `#/${wfKey}/${secId}`;
  const titleForFromId = (secId) =>
    sectionById.get(secId)?.title || builtinSectionById.get(secId)?.title || secId;

  const totalPct = progress ? progress.percent : 0;
  const lessonsDone = progress ? progress.lessons_done : 0;
  const lessonsTotal = progress ? progress.lessons_total : orderedSections.length;
  const progressLine = `${lessonsDone} of ${lessonsTotal} lessons done`;
  const categories = Array.isArray(progress?.categories) ? progress.categories : [];
  const showCategoryBars = categories.length > 1;
  const categoryPctByKey = new Map(categories.map((c) => [c.key, c.percent]));

  // Segments for overall progress bar (one per lesson from server).
  const overviewSegments = orderedSections.map((sec) => {
    const lp = lessonByPath.get(sec.id);
    return { w: lp ? lp.percent : 0 };
  });

  // Determine "Up next" lesson from server progress.next_lesson (never fall back to lesson 1).
  const nextSection = (() => {
    if (progress?.next_lesson?.path && sectionById.has(progress.next_lesson.path)) {
      return sectionById.get(progress.next_lesson.path);
    }
    return (
      orderedSections.find((s) => {
        const lp = lessonByPath.get(s.id);
        return !lp || (lp.state === 'open' && !lp.locked);
      }) || null
    );
  })();
  const nextLessonProgress = nextSection ? lessonByPath.get(nextSection.id) : null;
  const nextCategory = nextSection
    ? (nextLessonProgress?.category || nextSection.category || defaultCategoryForBase(wfKey))
    : '';
  const nextIsNested = Boolean(
    nextSection?.kind === 'workflow' ||
      nextSection?.kind === 'custom-workflow' ||
      nextLessonProgress?.nested
  );

  // Quiet second link when Up next is a nested workflow: next open non-nested lesson.
  const quietAlternativeSection = nextIsNested
    ? orderedSections.find((s) => {
        if (s.id === nextSection?.id || s.kind === 'workflow' || s.kind === 'custom-workflow') return false;
        const lp = lessonByPath.get(s.id);
        return !lp || (lp.state === 'open' && !lp.locked);
      }) || null
    : null;

  const nextIdx = nextSection ? displayIndex(nextSection, workflow) : '';
  const nextLead = (() => {
    if (!nextSection) return '';
    if (nextIsNested && nextLessonProgress?.nested) {
      const n = nextLessonProgress.nested;
      if (n.over === 'lessons') {
        const count = n.found || 0;
        return `A nested workflow with ${formatCount(count)} ${count === 1 ? 'lesson' : 'lessons'} on this target.`;
      }
      const noun = childNounFor(n.child_type, n.found);
      return `${formatCount(n.found)} ${noun} are waiting, each with its own ${n.lessons_each} lessons.`;
    }
    if (nextSection.kind === 'manual') {
      return 'A step you do by hand, then mark as done.';
    }
    const lt = getLessonText(wfKey, nextSection.id);
    return lt?.why || nextSection.summary || '';
  })();

  const resolveFromIds = (tile) => {
    const raw = typeof tile.from === 'function' ? tile.from(ws) : tile.from;
    return Array.isArray(raw) ? raw : [];
  };

  const kpiItems = (workflow.kpis || []).map((tile) => {
    const val = typeof tile.value === 'function' ? tile.value(ws) : null;
    const fromIds = resolveFromIds(tile);
    const linkSecId = fromIds.find((id) => sectionById.has(id)) || 'overview';
    const fromNames = fromIds.map(titleForFromId).filter(Boolean);
    return {
      key: tile.kind,
      label: tile.label,
      value: val,
      href: hrefFor(linkSecId),
      fromLabel: fromNames.length > 0 ? `from ${fromNames.join(', ')}` : '',
    };
  });

  const moreResults = Array.isArray(workflow.moreResults) ? workflow.moreResults : [];
  const moreResultsKindList = moreResults.map((m) => m.label).join(', ');

  const runningBySection = new Map();
  for (const job of targetRunningJobs) {
    const secId = job.sectionKey.split('/')[1] || 'overview';
    const list = runningBySection.get(secId) || [];
    list.push(job);
    runningBySection.set(secId, list);
  }

  const visibleProblems = showAllProblems ? problems : problems.slice(0, 3);
  const hiddenProblemsCount = Math.max(0, problems.length - visibleProblems.length);

  const matchingCustomWorkflows = Array.isArray(ws.customWorkflows)
    ? ws.customWorkflows.filter((w) => w && w.base === wfKey)
    : [];

  const formattedRecs = isAt100
    ? recommendations.map((item) => ({
        raw: item,
        copy: formatRecommendation(item, { ws, activeWorkflow: workflow, needsSetupTools }),
      }))
    : [];

  const openRecommendation = (rec) => {
    if (!rec) {
      ws.handleOpen?.();
      return;
    }
    if (rec.kind === 'add_parent') {
      if (rec.facts?.add_type === 'Company' || String(rec.target_type || '').toLowerCase() === 'wildcard') {
        ws.handleOpen?.({ type: 'Company', inputText: '' });
      } else {
        ws.handleOpen?.({ type: 'Wildcard', inputText: rec.facts?.wildcard || '' });
      }
      return;
    }
    if (rec.target_id && targetId && rec.target_id !== targetId) {
      const targetWf = String(rec.target_type || '').toLowerCase();
      const targetHash = rec.section ? `#/${targetWf}/${rec.section}` : `#/${targetWf}/overview`;
      const found = (ws.scopeTargets || []).find((t) => t.id === rec.target_id) || {
        id: rec.target_id,
        type: rec.target_type,
        scope_target: rec.target_name,
      };
      ws.selectTarget?.(found, targetHash);
      return;
    }
    const targetHash = rec.section ? hrefFor(rec.section) : hrefFor('overview');
    if (typeof ws.navigate === 'function') {
      ws.navigate(targetHash);
    } else {
      window.location.hash = targetHash;
    }
  };

  const subdomainCountForHero =
    Array.isArray(ws.consolidatedSubdomains) && ws.consolidatedSubdomains.length > 0
      ? ws.consolidatedSubdomains.length
      : (typeof ws.consolidatedCount === 'number' && ws.consolidatedCount > 0 ? ws.consolidatedCount : null);

  const heroDone = isAt100
    ? doneHeroCopy(ws.activeTarget?.type || wfKey, targetName, { subdomainCount: subdomainCountForHero })
    : null;

  // Group lessons by category for Overview below 100% when more than one category is present.
  const groupedCategorySections = (() => {
    const map = new Map();
    for (const sec of orderedSections) {
      const lp = lessonByPath.get(sec.id);
      const cat = lp?.category || sec.category || defaultCategoryForBase(wfKey);
      if (!map.has(cat)) map.set(cat, []);
      map.get(cat).push(sec);
    }
    const groups = [];
    for (const key of LESSON_CATEGORY_ORDER) {
      const list = map.get(key);
      if (list && list.length > 0) {
        groups.push({ key, info: categoryInfo(key), sections: list });
      }
    }
    return groups;
  })();

  const useCategoryBoxes = !isAt100 && groupedCategorySections.length > 1;

  const renderLessonRow = (sec) => {
    const idx = displayIndex(sec, workflow);
    const lp = lessonByPath.get(sec.id) || null;
    const isNested = sec.kind === 'workflow' || sec.kind === 'custom-workflow' || Boolean(lp?.nested);
    const isLocked = Boolean(
      lp?.locked ||
        (!lp && sec.needs && ws?.sectionLocks?.[sec.id]?.locked)
    );
    const hl = headlineOf(sec, ws);
    const hasFoundVal = hl.value !== null && hl.value !== undefined && hl.value > 0;
    const needsMeta = sec.needs ? dataKeyMeta(sec.needs) : null;

    let infoText = '';
    if (isLocked && needsMeta) {
      infoText = needsMeta.railHint;
    } else if (isNested && lp?.nested?.over === 'lessons') {
      const cnt = lp.nested.found || sec.nestedWorkflow?.sections?.length || 0;
      infoText = `A whole workflow: ${formatCount(cnt)} ${cnt === 1 ? 'lesson' : 'lessons'} on this target`;
    } else if (isNested && lp?.nested) {
      const n = lp.nested;
      infoText = `A whole workflow: ${n.lessons_each} lessons for each of ${formatCount(n.found)} ${childNounFor(n.child_type, n.found)}`;
    } else if (isNested) {
      infoText = 'A whole workflow inside this one';
    } else if (lp?.state === 'skipped') {
      infoText = "Every step skipped, so it doesn't count";
    } else if (lp?.state === 'nothing') {
      infoText = 'Nothing to do here';
    } else if (sec.kind === 'manual') {
      infoText = lp ? `${lp.steps_done} of ${lp.steps_total} steps · Step by hand` : 'Step by hand';
    } else if (lp) {
      infoText = `${lp.steps_done} of ${lp.steps_total} steps`;
      if (hasFoundVal && hl.unit) {
        const foundPiece = countOf(hl.value, hl.unit).trim();
        infoText += /\bfound$/i.test(foundPiece) ? `, ${foundPiece}` : `, ${foundPiece} found`;
      }
    } else {
      const lt = getLessonText(wfKey, sec.id);
      infoText = lt?.why || '';
    }

    let barSegments = null;
    if (isNested && lp?.nested && Array.isArray(lp.nested.percents) && lp.nested.percents.length > 0) {
      barSegments = lp.nested.percents.map((p) => ({ w: p }));
    } else if (!isNested && lp?.steps) {
      const counted = lp.steps.filter((st) => st.state !== 'skipped' && st.state !== 'nothing');
      barSegments = counted.map((st) => ({ w: st.state === 'done' ? 100 : 0 }));
    }

    const rightText = isLocked
      ? 'Locked'
      : lp?.state === 'skipped'
        ? 'Skipped'
        : lp?.state === 'nothing'
          ? 'Nothing to do'
          : `${lp ? lp.percent : 0}%`;
    const rightClass = [
      'af-overview-lesson-right',
      lp?.state === 'done' ? 'is-done' : '',
      isLocked || lp?.state === 'skipped' || lp?.state === 'nothing' ? 'is-muted' : '',
    ].filter(Boolean).join(' ');

    return (
      <a
        key={sec.id}
        href={hrefFor(sec.id)}
        className={`af-overview-lesson-row${isNested ? ' is-nested' : ''}${isLocked ? ' is-locked' : ''}`}
      >
        <span className="af-overview-lesson-idx">{idx}</span>
        <span className="af-overview-lesson-copy">
          <span className="af-overview-lesson-title">{sec.title}</span>
          <span className="af-overview-lesson-info">{infoText}</span>
        </span>
        <span className="af-overview-lesson-bar">
          <SegmentedBar
            size="sm"
            segments={barSegments}
            percent={lp ? lp.percent : 0}
          />
        </span>
        <span className={rightClass}>{rightText}</span>
      </a>
    );
  };

  return (
    <div className="af-section-pane af-overview-pane" data-section="overview">
      {!isAt100 && (
        <div className="af-sec-head-wrap">
          <header className="af-sec-head">
            <div className="af-sec-title">
              <h1 id="af-section-title" tabIndex={-1}>{targetName}</h1>
              <p className="af-sec-lead">{workflowSubtitle(wfKey, orderedSections.length)}</p>
            </div>
          </header>
        </div>
      )}

      {freshNewTargets.map((group) => {
        const isWildcardGroup = group.childType === 'Wildcard';
        const totalNew = group.items.length;
        const shown = group.items.slice(0, 5);
        const remaining = totalNew - shown.length;
        const heading = isWildcardGroup
          ? `${formatCount(totalNew)} new ${totalNew === 1 ? 'root domain' : 'root domains'} to open`
          : `${formatCount(totalNew)} new ${totalNew === 1 ? 'web server' : 'web servers'} to test`;
        const showDroppedNote =
          progress?.percent_without_new === 100 && totalPct < 100;

        return (
          <section
            key={`${group.sectionId}:${group.childType}`}
            className="af-overview-new-card"
            aria-label={heading}
            data-testid="overview-new-targets-card"
          >
            <div className="af-fresh-banner-head">
              <div>
                <h2 className="af-fresh-banner-noun" style={{ margin: 0 }}>
                  {heading}
                </h2>
                {showDroppedNote && (
                  <p className="af-fresh-banner-sub" style={{ margin: '4px 0 0' }}>
                    {`That's why this target went from 100% to ${totalPct}%.`}
                  </p>
                )}
              </div>
              <a href={hrefFor(group.sectionId)} className="af-inline-link">
                {remaining > 0 ? `See all ${formatCount(totalNew)}` : 'Open list'}
              </a>
            </div>
            <ul className="af-overview-new-list">
              {shown.map((row) => {
                const rk = `${group.childType}:${row.item_key || row.name}`;
                const s = row.server;
                const clues = cluesOf(row).slice(0, 3).map((c) => c.label);
                const metaParts = [];
                if (s?.status) metaParts.push(`HTTP ${s.status}`);
                if (s?.title) metaParts.push(s.title);
                if (clues.length > 0) metaParts.push(clues.join(', '));
                if (metaParts.length === 0 && row.first_found) {
                  metaParts.push(`Found ${formatFreshDate(row.first_found)}`);
                }
                const actionLabel = row.target_id
                  ? (Number(row.percent) > 0 ? 'Continue' : 'Open')
                  : isWildcardGroup
                    ? 'Open'
                    : 'Test';

                return (
                  <li key={rk} className="af-overview-new-row">
                    <span className={`af-fresh-tag af-fresh-tag--${row.tag === 'back' ? 'back' : 'new'}`}>
                      {row.tag === 'back' ? 'Back' : 'New'}
                    </span>
                    <div className="af-overview-new-info">
                      <span className="af-asset-mono">{isWildcardGroup ? row.name : titleWithPort(row)}</span>
                      {metaParts.length > 0 && (
                        <span className="af-fresh-banner-why">{metaParts.join(' \u00b7 ')}</span>
                      )}
                    </div>
                    <Button
                      tier="primary"
                      size="sm"
                      busy={busyNewTargetKey === rk}
                      busyLabel="Opening..."
                      onClick={() => handleOpenNewNestedRow(group, row)}
                    >
                      {actionLabel}
                    </Button>
                  </li>
                );
              })}
            </ul>
          </section>
        );
      })}

      {matchingCustomWorkflows.length > 0 && ws.activeTarget && typeof ws.assignTargetWorkflow === 'function' && (
        <div className="af-overview-wf-bar">
          <label htmlFor="af-overview-wf-select" className="af-overview-wf-label">
            Workflow
          </label>
          <select
            id="af-overview-wf-select"
            className="af-input af-overview-wf-select"
            value={ws.activeTarget.workflow_id || ''}
            onChange={(e) => {
              ws.assignTargetWorkflow(ws.activeTarget.id, e.target.value || null).catch(() => {});
            }}
          >
            <option value="">{`${ws.activeTarget.type} (default)`}</option>
            {matchingCustomWorkflows.map((cw) => (
              <option key={cw.id} value={cw.id}>
                {cw.name}
              </option>
            ))}
          </select>
          <span className="af-overview-wf-hint">Switching workflows keeps all saved results.</span>
        </div>
      )}

      {isAt100 && heroDone ? (
        <>
          <section className="af-btr-hero" aria-label="Target finished" data-testid="overview-done-hero">
            <div className="af-btr-hero-copy">
              <div className="af-btr-pct-row">
                <ProgressRing percent={100} state="done" size={32} />
                <span className="af-btr-pct">100%</span>
                <span className="af-btr-lessons-count">
                  {`${lessonsDone} of ${lessonsTotal} ${lessonsTotal === 1 ? 'lesson' : 'lessons'}`}
                </span>
              </div>
              <h1 id="af-section-title" tabIndex={-1} className="af-btr-headline">
                {heroDone.headline}
              </h1>
              <p className="af-btr-why">{heroDone.why}</p>
              <div className="af-btr-cta">
                {formattedRecs.length > 0 ? (
                  <Button
                    tier="primary"
                    size="lg"
                    onClick={() => openRecommendation(formattedRecs[0].raw)}
                  >
                    Back to recon
                  </Button>
                ) : (
                  <Button
                    tier="primary"
                    size="lg"
                    onClick={() => ws.handleOpen?.()}
                  >
                    {recsLoaded ? 'Add the next target' : 'Back to recon'}
                  </Button>
                )}
              </div>
            </div>

            <div className="af-btr-loop-wrap">
              <span className="visually-hidden">
                The workflow is a loop: Recon finds targets, Enumeration maps one app, Testing attacks it, and then the next round starts back at Recon.
              </span>
              <div className="af-btr-loop" aria-hidden="true">
                <div className="af-btr-loop-boxes">
                  {LESSON_CATEGORY_LIST.map((cat) => (
                    <div
                      key={cat.key}
                      className={`af-btr-loop-box${cat.key === 'recon' ? ' is-recon' : ''}`}
                    >
                      <CategoryIcon category={cat.key} size={18} decorative />
                      <span className="af-btr-loop-name">{cat.name}</span>
                      <span className="af-btr-loop-job">{cat.shortJob}</span>
                    </div>
                  ))}
                </div>
                <svg
                  className="af-btr-loop-arrow"
                  viewBox="0 0 360 32"
                  fill="none"
                  preserveAspectRatio="none"
                >
                  <path
                    d="M300 0V16Q300 24 292 24H68Q60 24 60 16V4"
                    stroke="currentColor"
                    strokeWidth="2"
                    strokeLinecap="round"
                  />
                  <path
                    d="M54 10L60 3L66 10"
                    stroke="currentColor"
                    strokeWidth="2"
                    strokeLinecap="round"
                    strokeLinejoin="round"
                  />
                </svg>
                <span className="af-btr-loop-caption">Then the next round starts.</span>
              </div>
            </div>
          </section>

          {formattedRecs.length > 0 && (
            <section className="af-btr-section" aria-label={heroDone.recHeading} data-testid="overview-recommendations">
              <div className="af-btr-section-head">
                <h2>{heroDone.recHeading}</h2>
                <span className="af-btr-section-sub">Best one first, picked from what you did here.</span>
              </div>
              <div className="af-btr-rec-list">
                {formattedRecs.map(({ raw, copy }, idxRec) => (
                  <div
                    key={`${raw.kind}:${raw.target_id}:${raw.section}:${idxRec}`}
                    className="af-btr-rec-row"
                    data-rec-kind={raw.kind}
                  >
                    <div className="af-btr-rec-copy">
                      <div className="af-btr-rec-title-line">
                        <span className="af-btr-rec-title">{copy.title}</span>
                        {copy.category && (
                          <span className="af-cat-chip">
                            <CategoryIcon category={copy.category} size={12} decorative />
                            <span>{categoryName(copy.category)}</span>
                          </span>
                        )}
                      </div>
                      <p className="af-btr-rec-why">{copy.reason}</p>
                    </div>
                    <div className="af-btr-rec-action">
                      <Button
                        tier="secondary"
                        size="md"
                        onClick={() => openRecommendation(raw)}
                      >
                        {copy.cta}
                      </Button>
                    </div>
                  </div>
                ))}
              </div>
            </section>
          )}

          {(kpiItems.length > 0 || moreResults.length > 0) && (
            <section className="af-btr-section" aria-label="What you found here">
              <div className="af-btr-section-head">
                <h2>What you found here</h2>
              </div>
              <div className="af-overview-found-row" role="region" aria-label="Key metrics">
                {kpiItems.map((item) => {
                  const hasVal = item.value !== null && item.value !== undefined;
                  return (
                    <a key={item.key} href={item.href} className="af-overview-found-chip" title={item.fromLabel || item.label}>
                      <b>{hasVal ? formatCount(item.value) : '-'}</b>
                      <span>{item.label}</span>
                      {item.fromLabel && <span className="visually-hidden">{item.fromLabel}</span>}
                    </a>
                  );
                })}
                {moreResults.length > 0 && (
                  <button
                    type="button"
                    className="af-overview-found-chip"
                    aria-expanded={moreOpen}
                    aria-controls="af-more-results"
                    onClick={() => setMoreOpen((v) => !v)}
                  >
                    <span>
                      {moreOpen
                        ? 'Hide more results'
                        : `More results (${moreResults.length} ${moreResults.length === 1 ? 'kind' : 'kinds'})`}
                    </span>
                    {!moreOpen && moreResultsKindList && (
                      <span className="visually-hidden">{`: ${moreResultsKindList}`}</span>
                    )}
                  </button>
                )}
              </div>
            </section>
          )}
        </>
      ) : (
        <div className="af-overview-hero-grid">
          <section className="af-overview-progress-card" aria-label="Workflow progress">
            <div className="af-overview-progress-head">
              <span className="af-overview-big-pct">{`${totalPct}%`}</span>
              <span className="af-overview-muted">{progressLine}</span>
            </div>
            {showCategoryBars ? (
              <div className="af-overview-cat-bars" aria-label="Progress by category" data-testid="overview-category-bars">
                {categories.map((cat) => (
                  <div key={cat.key} className="af-overview-cat-bar-row">
                    <CategoryIcon category={cat.key} size={14} decorative />
                    <span className="af-overview-cat-bar-name">{categoryName(cat.key)}</span>
                    <span className="af-overview-cat-bar-track" aria-hidden="true">
                      <span className="af-overview-cat-bar-fill" style={{ width: `${cat.percent}%` }} />
                    </span>
                    <span className="af-overview-cat-bar-pct">{`${cat.percent}%`}</span>
                  </div>
                ))}
              </div>
            ) : (
              <SegmentedBar segments={overviewSegments} percent={totalPct} label={progressLine} />
            )}
            <div className="af-overview-found-row" role="region" aria-label="Key metrics">
              {kpiItems.map((item) => {
                const hasVal = item.value !== null && item.value !== undefined;
                return (
                  <a key={item.key} href={item.href} className="af-overview-found-chip" title={item.fromLabel || item.label}>
                    <b>{hasVal ? formatCount(item.value) : '-'}</b>
                    <span>{item.label}</span>
                    {item.fromLabel && <span className="visually-hidden">{item.fromLabel}</span>}
                  </a>
                );
              })}
              {moreResults.length > 0 && (
                <button
                  type="button"
                  className="af-overview-found-chip"
                  aria-expanded={moreOpen}
                  aria-controls="af-more-results"
                  onClick={() => setMoreOpen((v) => !v)}
                >
                  <span>
                    {moreOpen
                      ? 'Hide more results'
                      : `More results (${moreResults.length} ${moreResults.length === 1 ? 'kind' : 'kinds'})`}
                  </span>
                  {!moreOpen && moreResultsKindList && (
                    <span className="visually-hidden">{`: ${moreResultsKindList}`}</span>
                  )}
                </button>
              )}
            </div>
          </section>

          {nextSection && (
            <section className="af-overview-next-card" aria-label="Up next">
              <div className="af-overview-next-top">
                <span className="af-overview-next-kicker">Up next</span>
                {nextCategory && (
                  <span className="af-cat-chip">
                    <CategoryIcon category={nextCategory} size={12} decorative />
                    <span>{categoryName(nextCategory)}</span>
                  </span>
                )}
              </div>
              <h2 className="af-overview-next-title">
                {nextIdx ? `${nextIdx} ${nextSection.title}` : nextSection.title}
              </h2>
              {nextLead && <p className="af-overview-next-lead">{nextLead}</p>}
              <div className="af-overview-next-actions">
                <a
                  href={hrefFor(nextSection.id)}
                  className="af-ui-btn af-ui-btn--primary af-ui-btn--lg"
                >
                  Continue
                </a>
                {quietAlternativeSection && (
                  <a
                    href={hrefFor(quietAlternativeSection.id)}
                    className="af-inline-link"
                  >
                    {`Or keep looking for targets: ${quietAlternativeSection.title}`}
                  </a>
                )}
              </div>
            </section>
          )}
        </div>
      )}

      {moreResults.length > 0 && moreOpen && (
        <div id="af-more-results" className="af-more-results">
          {moreResults.map((item) => {
            const val = typeof item.value === 'function' ? item.value(ws) : null;
            const missing = val === null || val === undefined;
            const fromIds = resolveFromIds(item);
            const firstId = fromIds[0];
            const firstSec = firstId ? sectionById.get(firstId) : null;
            return (
              <div key={item.kind} className="af-more-results-row">
                <span className="af-more-results-label">{item.label}</span>
                <span className={`af-more-results-val${missing ? ' is-empty' : ''}`}>
                  {missing ? '-' : formatCount(val)}
                </span>
                {firstSec && (
                  <span className="af-more-results-from">
                    from{' '}
                    <a className="af-inline-link" href={hrefFor(firstSec.id)}>
                      {firstSec.title}
                    </a>
                  </span>
                )}
              </div>
            );
          })}
        </div>
      )}

      {(targetRunningJobs.length > 0 || problems.length > 0) && (
        <div className="af-overview-split">
          {targetRunningJobs.length > 0 && (
            <section className="af-overview-box" aria-label="Running now">
              <div className="af-overview-box-head">
                <h3>Running now</h3>
                <span className="af-badge">{targetRunningJobs.length}</span>
              </div>
              <div className="af-overview-box-body">
                {[...runningBySection.entries()].map(([secId, jobs]) => {
                  const sec = sectionById.get(secId);
                  const secTitle = sec?.title || (secId === 'overview' ? 'Overview' : secId);
                  return (
                    <div key={secId} className="af-overview-run-group">
                      <a className="af-inline-link af-overview-group-link" href={hrefFor(secId)}>
                        {secTitle}
                      </a>
                      {jobs.map((job) => (
                        <RunningJobStrip key={job.toolKey} job={job} nowMs={nowMs} />
                      ))}
                    </div>
                  );
                })}
              </div>
            </section>
          )}

          {problems.length > 0 && (
            <section className="af-overview-box" aria-label="Needs attention">
              <div className="af-overview-box-head">
                <h3>Needs attention</h3>
                <span className="af-badge">{problems.length}</span>
              </div>
              <div className="af-overview-box-body">
                {visibleProblems.map((prob) => (
                  <div key={prob.id} className="af-overview-problem">
                    <a className="af-inline-link af-overview-group-link" href={prob.sectionHref}>
                      {prob.sectionTitle}
                    </a>
                    <Callout tone={prob.tone} compact action={prob.action}>
                      {prob.text}
                    </Callout>
                  </div>
                ))}
                {hiddenProblemsCount > 0 && (
                  <Button tier="link" size="sm" onClick={() => setShowAllProblems(true)}>
                    {`${hiddenProblemsCount} more`}
                  </Button>
                )}
                {showAllProblems && problems.length > 3 && (
                  <Button tier="link" size="sm" onClick={() => setShowAllProblems(false)}>
                    Show fewer
                  </Button>
                )}
              </div>
            </section>
          )}
        </div>
      )}

      {overviewExtra}

      <section className="af-overview-pipeline" aria-label="Lessons">
        <h2>Lessons</h2>
        {workflow && orderedSections.length === 0 && (
          <p className="af-ct-muted">
            This workflow has no steps yet.{' '}
            {ws?.activeTarget?.workflow_id && (
              <a className="af-inline-link" href={`#/workflows/${ws.activeTarget.workflow_id}`}>
                Add steps
              </a>
            )}
          </p>
        )}
        {useCategoryBoxes ? (
          <div className="af-overview-cat-groups" data-testid="overview-category-groups">
            {groupedCategorySections.map((group) => {
              const catPct = categoryPctByKey.has(group.key) ? categoryPctByKey.get(group.key) : null;
              return (
                <section
                  key={group.key}
                  className="af-overview-cat-box"
                  aria-label={group.info?.name || group.key}
                >
                  <div className="af-overview-cat-box-head">
                    <div className="af-overview-cat-box-title-wrap">
                      <CategoryIcon category={group.key} size={16} decorative />
                      <div>
                        <h3 className="af-overview-cat-box-title">{group.info?.name || group.key}</h3>
                        {group.info?.meaning && (
                          <p className="af-overview-cat-box-meaning">{group.info.meaning}</p>
                        )}
                      </div>
                    </div>
                    {catPct !== null && (
                      <span className={`af-overview-cat-box-pct${catPct === 100 ? ' is-done' : ''}`}>
                        {`${catPct}%`}
                      </span>
                    )}
                  </div>
                  <div className="af-overview-cat-box-list">
                    {group.sections.map((sec) => renderLessonRow(sec))}
                  </div>
                </section>
              );
            })}
          </div>
        ) : (
          <div className="af-overview-lessons">
            {orderedSections.map((sec) => renderLessonRow(sec))}
          </div>
        )}
      </section>

      <AssetHistoryChart
        targetId={targetId}
        targetType={ws.activeTarget?.type}
        onOpenAssetList={ws.handleOpenAssetListModal}
        refreshKey={ws.assetRefreshKey || 0}
      />

      <Pager workflow={workflow} sectionId="overview" hrefForSection={ws.hrefForSection} />
    </div>
  );
}
