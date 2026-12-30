import React, { useEffect, useMemo, useState } from 'react';
import { useWorkspace } from './WorkspaceContext';
import { useOptionalTargetProgress } from './useTargetProgress';
import OverviewPane from './overview/OverviewPane';
import SectionHeader from '../shell/SectionHeader';
import useSectionSummary from '../shell/useSectionSummary';
import Pager from '../shell/Pager';
import {
  Button,
  LessonCompleteBanner,
  NestedLayersIcon,
  ProgressRing,
  SegmentedBar,
  UnderstandItPanel,
} from '../components/ui';
import { showToast } from '../components/ui/ToastProvider';
import { LockedStepPanel, UnlockBanner } from './shared/LockedStepPanel';
import CustomToolStepRows from './shared/CustomToolStepRows';
import { SectionMovedToolsProvider, SectionOffToolsProvider } from '../contexts/SectionOffToolsContext';
import { LessonStepProvider } from '../contexts/LessonStepContext';
import { SectionRegistryCardGrid } from './sections/cardRegistry';
import { getLessonText } from '../data/lessonText';
import { displayIndex, headlineOf, orderSections } from './sections/derive';
import { resolveSectionByPath, serializeHashRoute } from '../shell/useHashRoute';
import { formatCount } from '../utils/formatters';
import {
  assetKindNoun,
  calendarDayDiff,
  formatDaysAgo,
  formatFoundByList,
  formatFreshCountTitle,
  formatFreshDate,
  isAtLeast24HoursAgo,
  nextLessonForFreshRound,
} from '../utils/freshDates';

function findLessonProgressAlongTrail(progress, trail) {
  if (!progress || !Array.isArray(trail) || trail.length === 0) return null;
  let lessonsList = Array.isArray(progress.lessons) ? progress.lessons : [];
  let found = null;
  for (let i = 0; i < trail.length; i += 1) {
    const seg = trail[i].segment;
    found = lessonsList.find((l) => l.path === seg) || null;
    if (!found) return null;
    if (i < trail.length - 1) {
      lessonsList = Array.isArray(found.nested?.lessons) ? found.nested.lessons : [];
    }
  }
  return found;
}

function LessonEnd({ section, workflowKey, ws, ...banner }) {
  const { running, queued } = useSectionSummary(section, workflowKey, ws);
  return <LessonCompleteBanner running={running + queued > 0} {...banner} />;
}

/**
 * Renders either the workflow Overview or one routed lesson inside the shell pane.
 * Supports built-in lessons, built-in nested target workflows, custom kind:"manual"
 * plain-text lessons, and custom kind:"workflow" (over:"lessons") nested workflows
 * via multi-segment hash routes up to 5 levels deep.
 */
export default function WorkflowPane({ workflow, overviewExtra = null, hrefForSection = null }) {
  const ws = useWorkspace();
  const progressCtx = useOptionalTargetProgress();
  const progress = progressCtx?.progress || ws?.targetProgress || null;
  const [overriddenKey, setOverriddenKey] = useState(null);
  const [assetChanges, setAssetChanges] = useState(null);
  const [showAllFresh, setShowAllFresh] = useState(false);

  const rawSectionId = ws.route?.sectionId || 'overview';
  const targetId = ws.activeTarget?.id || '';
  const resolvedHrefForSection = hrefForSection || ws.hrefForSection || null;

  const resolvedRoute = useMemo(
    () => resolveSectionByPath(workflow, rawSectionId),
    [workflow, rawSectionId]
  );
  const section = resolvedRoute.section;
  const trail = resolvedRoute.trail;
  const resolvedPath = resolvedRoute.resolvedPath;
  const containingWorkflow = resolvedRoute.parentWorkflow || workflow;
  const pathPrefix = trail.length > 1 ? trail.slice(0, -1).map((t) => t.segment).join('/') : '';
  const visitKey = `${targetId}:${resolvedPath}`;

  useEffect(() => {
    setOverriddenKey(null);
    setAssetChanges(null);
    setShowAllFresh(false);
  }, [visitKey]);

  const setLessonNewCount = ws.setLessonNewCount;
  const assetRefreshKey = ws.assetRefreshKey || 0;
  const sectionIdForFetch =
    section && section.id && section.kind !== 'workflow' && section.kind !== 'custom-workflow'
      ? section.id
      : '';

  useEffect(() => {
    if (!targetId || !sectionIdForFetch || resolvedPath === 'overview' || typeof fetch !== 'function') {
      setAssetChanges(null);
      return undefined;
    }
    let cancelled = false;
    fetch(
      `/api/scopetarget/${encodeURIComponent(targetId)}/asset-changes?section=${encodeURIComponent(sectionIdForFetch)}`
    )
      .then((res) => (res && res.ok ? res.json() : null))
      .then((data) => {
        if (cancelled) return;
        if (data && data.kind) {
          setAssetChanges(data);
          setLessonNewCount?.(sectionIdForFetch, (Number(data.new) || 0) + (Number(data.back) || 0));
        } else {
          setAssetChanges(null);
        }
      })
      .catch(() => {
        if (!cancelled) setAssetChanges(null);
      });
    return () => {
      cancelled = true;
    };
  }, [targetId, sectionIdForFetch, resolvedPath, assetRefreshKey, progress?.percent, setLessonNewCount]);

  const orderedSections = useMemo(
    () => (containingWorkflow ? orderSections(containingWorkflow.sections || []) : []),
    [containingWorkflow]
  );

  const lessonProgress = useMemo(
    () => findLessonProgressAlongTrail(progress, trail),
    [progress, trail]
  );

  const siblingLessonsProgress = useMemo(() => {
    if (!progress) return [];
    if (trail.length <= 1) return Array.isArray(progress.lessons) ? progress.lessons : [];
    const parentLp = findLessonProgressAlongTrail(progress, trail.slice(0, -1));
    return Array.isArray(parentLp?.nested?.lessons) ? parentLp.nested.lessons : [];
  }, [progress, trail]);

  const runSetMark = async (stepKey, state) => {
    const fn = progressCtx?.setMark || ws?.setProgressMark;
    if (typeof fn !== 'function') return null;
    try {
      return await fn({ step: stepKey, item: '', state });
    } catch (err) {
      showToast({ variant: 'danger', title: err?.message || 'Could not update step progress' });
      return null;
    }
  };

  const lessonStepCtxValue = useMemo(() => {
    if (!section || !workflow) return null;
    const stepsByKey = new Map();
    const stepsByTool = new Map();
    let nextStepKey = null;
    let visibleNum = 0;

    for (const st of lessonProgress?.steps || []) {
      if (st.state !== 'skipped' && st.state !== 'nothing') {
        visibleNum += 1;
      }
      const annotated = { ...st, displayNum: visibleNum || 1 };
      stepsByKey.set(st.key, annotated);
      const lastSeg = String(st.key || '').split('/').pop();
      if (lastSeg && !stepsByTool.has(lastSeg)) {
        stepsByTool.set(lastSeg, annotated);
      }
      if (!nextStepKey && st.state === 'todo') {
        nextStepKey = st.key;
      }
    }

    return {
      active: true,
      workflowKey: workflow.workflow,
      sectionId: section.id,
      lessonProgress,
      stepsByKey,
      stepsByTool,
      nextStepKey,
      assetChanges,
      onOpenAssetList: ws.handleOpenAssetListModal,
      setMark: runSetMark,
      markingStep: progressCtx?.markingStep || null,
    };
  }, [section, workflow, lessonProgress, assetChanges, progressCtx, ws]); // eslint-disable-line react-hooks/exhaustive-deps

  const newestStepAt = useMemo(() => {
    let best = null;
    for (const st of lessonProgress?.steps || []) {
      if (st?.state === 'done' && st?.at) {
        const ms = new Date(st.at).getTime();
        if (!Number.isNaN(ms) && (!best || ms > best.ms)) {
          best = { raw: st.at, ms };
        }
      }
    }
    return best ? best.raw : null;
  }, [lessonProgress]);

  const movedToolsCtx = useMemo(() => {
    const movedOut = new Set();
    for (const s of containingWorkflow?.sections || []) {
      if (Array.isArray(s.movedTools)) {
        for (const ck of s.movedTools) movedOut.add(ck);
      }
    }
    const movedIn = Array.isArray(section?.movedTools) ? section.movedTools : [];
    return { movedOut, movedIn };
  }, [containingWorkflow, section]);

  if (!workflow) return null;

  const unlockedIds = Array.isArray(ws.freshlyUnlockedIds) ? ws.freshlyUnlockedIds : [];
  const unlockBanner = (
    <UnlockBanner
      workflow={workflow}
      unlockedIds={unlockedIds}
      currentSectionId={resolvedPath}
      onDismiss={ws.dismissUnlockedSection}
      hrefForSection={resolvedHrefForSection}
    />
  );

  if (resolvedPath === 'overview' || !section) {
    return (
      <>
        {unlockBanner}
        <OverviewPane
          workflow={workflow}
          ws={ws}
          overviewExtra={overviewExtra}
        />
      </>
    );
  }

  const hrefFor = (secId) => {
    const full = secId === 'overview' ? 'overview' : secId;
    return typeof resolvedHrefForSection === 'function'
      ? resolvedHrefForSection(full)
      : `#/${workflow.workflow}/${full}`;
  };

  const hrefForSibling = (siblingId) => {
    if (siblingId === 'overview') return hrefFor('overview');
    const full = pathPrefix ? `${pathPrefix}/${siblingId}` : siblingId;
    return hrefFor(full);
  };

  const targetDisplayName = ws.activeTarget?.scope_target || 'This target';
  const isTargetAt100 = Boolean(
    progress && Number(progress.percent) === 100 && Number(progress.lessons_total) > 0
  );
  const lastLessonMessage = `That was the last one. ${targetDisplayName} is at 100%.`;

  const ancestorCrumb = trail.length > 1 ? (
    <nav className="af-nested-trail" aria-label="Workflow path">
      <a className="af-inline-link" href={hrefFor('overview')}>
        {workflow.customName || `${workflow.workflow.toUpperCase()} workflow`}
      </a>
      {trail.slice(0, -1).map((node) => (
        <React.Fragment key={node.path}>
          <span aria-hidden="true"> / </span>
          <a className="af-inline-link" href={hrefFor(node.path)}>
            {node.section.title}
          </a>
        </React.Fragment>
      ))}
    </nav>
  ) : null;

  // Custom nested workflow on the same target (kind: "custom-workflow", over: "lessons").
  if (section.kind === 'custom-workflow') {
    const nestedWf = section.nestedWorkflow;
    const nestedSections = nestedWf ? orderSections(nestedWf.sections || []) : [];
    const nestedLpByPath = new Map((lessonProgress?.nested?.lessons || []).map((l) => [l.path, l]));
    const pct = lessonProgress ? lessonProgress.percent : 0;
    const finished = lessonProgress?.nested?.finished ?? 0;
    const total = lessonProgress?.nested?.found ?? nestedSections.length;
    const segments = Array.isArray(lessonProgress?.nested?.percents) && lessonProgress.nested.percents.length > 0
      ? lessonProgress.nested.percents.map((p) => ({ w: p }))
      : nestedSections.map((s) => ({ w: nestedLpByPath.get(s.id)?.percent || 0 }));
    const isSkipped = lessonProgress?.state === 'skipped';
    const hasProgress = pct > 0 || finished > 0;

    return (
      <div className="af-section-pane" data-section={resolvedPath}>
        {unlockBanner}
        <div className="af-nested-pane">
          <section className="af-nested-hero" aria-label={section.title}>
            <div className="af-nested-hero-crumb">
              <a href={hrefFor('overview')} className="af-inline-link">
                {workflow.customName || `${workflow.workflow} workflow`}
              </a>
              {trail.slice(0, -1).map((node) => (
                <React.Fragment key={node.path}>
                  <span aria-hidden="true">/</span>
                  <a href={hrefFor(node.path)} className="af-inline-link">
                    {node.section.title}
                  </a>
                </React.Fragment>
              ))}
            </div>

            <div className="af-nested-hero-top">
              <div className="af-nested-hero-copy">
                <span className="af-nested-hero-kicker">
                  <NestedLayersIcon size={18} />
                  <span>A whole workflow inside this one</span>
                </span>
                <h1 id="af-section-title" className="af-nested-hero-title" tabIndex={-1}>
                  {section.title}
                </h1>
                <p className="af-nested-hero-why">
                  {`${total} ${total === 1 ? 'lesson' : 'lessons'} worked on this same target.`}
                </p>
              </div>
              <div className="af-nested-hero-stat">
                <b className="af-nested-hero-pct">{isSkipped ? 'Skipped' : `${pct}%`}</b>
                <span className="af-nested-hero-count">
                  {`${finished} of ${total} ${total === 1 ? 'lesson' : 'lessons'} done`}
                </span>
                {section.customSkipKey && !hasProgress && (
                  <Button
                    tier="link"
                    size="sm"
                    onClick={() => runSetMark(section.customSkipKey, isSkipped ? '' : 'skipped')}
                  >
                    {isSkipped ? 'Bring it back' : 'Skip workflow'}
                  </Button>
                )}
              </div>
            </div>

            <SegmentedBar
              tone="nested"
              segments={segments}
              percent={pct}
              label={`${finished} of ${total} lessons done`}
            />
          </section>

          <section className="af-overview-pipeline" aria-label="Lessons in this workflow">
            <h2>Lessons</h2>
            <div className="af-overview-lessons">
              {nestedSections.map((childSec) => {
                const cIdx = displayIndex(childSec, nestedWf);
                const cLp = nestedLpByPath.get(childSec.id) || null;
                const childHref = hrefFor(`${resolvedPath}/${childSec.id}`);
                const cIsNested = childSec.kind === 'workflow' || childSec.kind === 'custom-workflow' || Boolean(cLp?.nested);
                const cPct = cLp ? cLp.percent : 0;
                const cRight = cLp?.state === 'skipped'
                  ? 'Skipped'
                  : cLp?.state === 'nothing'
                    ? 'Nothing to do'
                    : `${cPct}%`;
                const cInfo = childSec.kind === 'manual'
                  ? 'Step by hand'
                  : cIsNested && cLp?.nested
                    ? `A whole workflow: ${cLp.nested.found || 0} lessons`
                    : cLp
                      ? `${cLp.steps_done} of ${cLp.steps_total} steps`
                      : '';
                return (
                  <a
                    key={childSec.id}
                    href={childHref}
                    className={`af-overview-lesson-row${cIsNested ? ' is-nested' : ''}`}
                  >
                    <span className="af-overview-lesson-idx">{cIdx}</span>
                    <span className="af-overview-lesson-copy">
                      <span className="af-overview-lesson-title">{childSec.title}</span>
                      {cInfo && <span className="af-overview-lesson-info">{cInfo}</span>}
                    </span>
                    <span className="af-overview-lesson-bar">
                      <SegmentedBar size="sm" percent={cPct} />
                    </span>
                    <span className={`af-overview-lesson-right${cLp?.state === 'done' ? ' is-done' : ''}`}>
                      {cRight}
                    </span>
                  </a>
                );
              })}
            </div>
          </section>
        </div>

        <Pager workflow={containingWorkflow} sectionId={section.id} hrefForSection={hrefForSibling} />
      </div>
    );
  }

  // Custom step with user-added tools (kind: "custom").
  if (section.kind === 'custom') {
    const sectionLocks = ws.sectionLocks || {};
    const isCustomLocked = Boolean(
      lessonProgress ? lessonProgress.locked : sectionLocks[section.id]?.locked
    );
    const isCustomOverridden = overriddenKey === visitKey;
    const isDone = lessonProgress?.state === 'done';
    const lpByPath = new Map(siblingLessonsProgress.map((l) => [l.path, l]));
    const curIdx = orderedSections.findIndex((s) => s.id === section.id);
    const nextAfterCustom = isDone
      ? orderedSections.slice(curIdx + 1).find((s) => {
          const lp = lpByPath.get(s.id);
          return !lp || (lp.state === 'open' && !lp.locked);
        }) || null
      : null;

    return (
      <div className="af-section-pane" data-section={resolvedPath}>
        {unlockBanner}
        {ancestorCrumb}
        <SectionHeader
          section={section}
          workflow={containingWorkflow}
          ws={ws}
          lessonProgress={lessonProgress}
          hrefForSection={hrefForSibling}
        />

        {isCustomLocked && !isCustomOverridden ? (
          <LockedStepPanel
            section={section}
            workflow={containingWorkflow}
            ws={ws}
            sectionLocks={sectionLocks}
            onOverride={() => setOverriddenKey(visitKey)}
            hrefForSection={hrefForSibling}
          />
        ) : (
          <div className="af-lesson-layout">
            <div className="af-lesson-main">
              {section.note && (
                <div className="af-manual-note-box" data-testid="custom-step-note">
                  <p className="af-manual-note-text">{section.note}</p>
                </div>
              )}

              {Array.isArray(section.movedTools) && section.movedTools.length > 0 && (
                <SectionOffToolsProvider value={section.offTools || null}>
                  <SectionMovedToolsProvider value={movedToolsCtx}>
                    <LessonStepProvider value={lessonStepCtxValue}>
                      <SectionRegistryCardGrid
                        sectionKey={`custom/${section.id}`}
                        ws={ws}
                        cards={[]}
                      />
                    </LessonStepProvider>
                  </SectionMovedToolsProvider>
                </SectionOffToolsProvider>
              )}

              <CustomToolStepRows
                targetId={targetId}
                workflowId={section.sourceWorkflowId || containingWorkflow?.customWorkflowId || ''}
                sectionId={section.id}
                isCustomSection
                workflowKey={workflow.workflow}
                toolRefs={section.tools || []}
                lessonProgress={lessonProgress}
                assetChanges={assetChanges}
                onSetMark={runSetMark}
                startIndex={(Array.isArray(section.movedTools) ? section.movedTools.length : 0) + 1}
              />

              {isDone && (
                <LessonCompleteBanner
                  message={isTargetAt100 ? lastLessonMessage : `You finished ${section.title}.`}
                  nextLabel={isTargetAt100 ? 'Back to recon' : (nextAfterCustom ? `Next: ${nextAfterCustom.title}` : '')}
                  nextHref={isTargetAt100 ? hrefFor('overview') : (nextAfterCustom ? hrefForSibling(nextAfterCustom.id) : '')}
                />
              )}
            </div>
          </div>
        )}

        <Pager workflow={containingWorkflow} sectionId={section.id} hrefForSection={hrefForSibling} />
      </div>
    );
  }

  // Custom step by hand (kind: "manual"): strictly plain-text title and note (NO Markdown, NO HTML, NO links).
  if (section.kind === 'manual') {
    const stepKey = section.manualStepKey;
    const stepState = lessonProgress?.steps?.[0]?.state || 'todo';
    const isDone = stepState === 'done' || lessonProgress?.state === 'done';
    const isSkipped = stepState === 'skipped' || lessonProgress?.state === 'skipped';

    const lpByPath = new Map(siblingLessonsProgress.map((l) => [l.path, l]));
    const curIdx = orderedSections.findIndex((s) => s.id === section.id);
    const nextAfterManual = isDone
      ? orderedSections.slice(curIdx + 1).find((s) => {
          const lp = lpByPath.get(s.id);
          return !lp || (lp.state === 'open' && !lp.locked);
        }) || null
      : null;

    return (
      <div className="af-section-pane" data-section={resolvedPath}>
        {unlockBanner}
        {ancestorCrumb}
        <SectionHeader
          section={section}
          workflow={containingWorkflow}
          ws={ws}
          lessonProgress={lessonProgress}
          hrefForSection={hrefForSibling}
        />

        <div className="af-lesson-layout">
          <div className="af-lesson-main">
            {section.note && (
              <div className="af-manual-note-box" data-testid="manual-step-note">
                <p className="af-manual-note-text">{section.note}</p>
              </div>
            )}

            <div className="af-lesson-steps">
              <article className={`af-lesson-step-row${isSkipped ? ' is-muted' : ''}`}>
                <div className="af-lesson-step-mainline">
                  {isDone ? (
                    <ProgressRing percent={100} state="done" size={32} label="Done" />
                  ) : isSkipped ? (
                    <span className="af-lesson-step-badge is-muted" aria-label="Skipped">-</span>
                  ) : (
                    <span className="af-lesson-step-badge is-next">1</span>
                  )}

                  <div className="af-lesson-step-copy">
                    <div className="af-lesson-step-title-row">
                      <h3 className="af-lesson-step-title">{section.title}</h3>
                    </div>
                    <p className="af-lesson-step-line">
                      {isSkipped
                        ? "Skipped. It doesn't count against you."
                        : isDone
                          ? 'Marked as done.'
                          : 'Do this step by hand, then mark it done.'}
                    </p>
                  </div>

                  <div className="af-lesson-step-actions">
                    {isSkipped ? (
                      <Button tier="secondary" size="md" onClick={() => runSetMark(stepKey, '')}>
                        Bring it back
                      </Button>
                    ) : isDone ? (
                      <Button tier="secondary" size="md" onClick={() => runSetMark(stepKey, '')}>
                        Mark not done
                      </Button>
                    ) : (
                      <>
                        <Button tier="link" size="sm" onClick={() => runSetMark(stepKey, 'skipped')}>
                          Skip
                        </Button>
                        <Button tier="primary" size="md" onClick={() => runSetMark(stepKey, 'done')}>
                          Mark as done
                        </Button>
                      </>
                    )}
                  </div>
                </div>
              </article>
            </div>

            {isDone && (
              <LessonCompleteBanner
                message={isTargetAt100 ? lastLessonMessage : `You finished ${section.title}.`}
                nextLabel={isTargetAt100 ? 'Back to recon' : (nextAfterManual ? `Next: ${nextAfterManual.title}` : '')}
                nextHref={isTargetAt100 ? hrefFor('overview') : (nextAfterManual ? hrefForSibling(nextAfterManual.id) : '')}
              />
            )}
          </div>
        </div>

        <Pager workflow={containingWorkflow} sectionId={section.id} hrefForSection={hrefForSibling} />
      </div>
    );
  }

  // Standard built-in lesson or built-in nested target workflow (company/url-workflow, etc.).
  const sectionLocks = ws.sectionLocks || {};
  const isLocked = Boolean(
    (lessonProgress ? lessonProgress.locked : sectionLocks[section.id]?.locked)
  );
  const isOverridden = overriddenKey === visitKey;
  const isNested = section.kind === 'workflow' || Boolean(lessonProgress?.nested);
  const Body = section.Body;

  // Determine the next open lesson after this one for the "Lesson complete" panel.
  const nextSectionAfter = (() => {
    if (!lessonProgress || lessonProgress.state !== 'done' || isNested) return null;
    const lpByPath = new Map(siblingLessonsProgress.map((l) => [l.path, l]));
    const curIdx = orderedSections.findIndex((s) => s.id === section.id);
    const isCandidate = (s) => {
      const lp = lpByPath.get(s.id);
      return !lp || (lp.state === 'open' && !lp.locked);
    };
    for (let i = curIdx + 1; i < orderedSections.length; i += 1) {
      if (isCandidate(orderedSections[i])) return orderedSections[i];
    }
    return orderedSections.find((s) => s.id !== section.id && isCandidate(s)) || null;
  })();

  const lessonCopy = getLessonText(workflow.workflow, section.id);
  const hl = headlineOf(section, ws);
  const completeMessage = isTargetAt100
    ? lastLessonMessage
    : (!isNested && lessonProgress?.state === 'done' && lessonCopy?.won
        ? lessonCopy.won(typeof hl?.value === 'number' ? hl.value : 0)
        : '');
  const nextSectionIdx = nextSectionAfter ? displayIndex(nextSectionAfter, containingWorkflow) : '';
  const nextLabel = isTargetAt100
    ? 'Back to recon'
    : (nextSectionAfter
        ? `Next: ${nextSectionIdx ? `${nextSectionIdx} ` : ''}${nextSectionAfter.title}`
        : '');
  const nextHref = isTargetAt100
    ? hrefFor('overview')
    : (nextSectionAfter ? hrefForSibling(nextSectionAfter.id) : '');

  const handleNavigateDoc = (docPath, heading) => {
    if (typeof ws.navigate === 'function') {
      ws.navigate(
        serializeHashRoute({
          view: 'docs',
          sectionId: docPath,
          headingId: heading || null,
        })
      );
    }
  };

  // Fresh-round prompt, summary banner, and gone footer (BUILD.md sections 6 & 9).
  const now = new Date();
  const freshTotal = (Number(assetChanges?.new) || 0) + (Number(assetChanges?.back) || 0);
  const freshGone = Number(assetChanges?.gone) || 0;
  const freshHasStepRuns =
    assetChanges?.steps && Object.keys(assetChanges.steps).length > 0;
  const isLiveCrawlingDone =
    !isNested &&
    workflow.workflow === 'url' &&
    section.id === 'live-crawling' &&
    lessonProgress?.state === 'done';
  const showOldLessonPrompt =
    isLiveCrawlingDone ||
    (!isNested &&
      lessonProgress?.state === 'done' &&
      Boolean(newestStepAt) &&
      isAtLeast24HoursAgo(newestStepAt, now) &&
      !freshHasStepRuns);

  const oldLessonPromptText = (() => {
    if (!showOldLessonPrompt) return '';
    if (isLiveCrawlingDone) {
      return 'Run these again to find pages that were added.';
    }
    const diff = calendarDayDiff(newestStepAt, now);
    const when =
      diff === 1
        ? 'yesterday'
        : `on ${formatFreshDate(newestStepAt, { now })}, ${formatDaysAgo(newestStepAt, now)}`;
    if (assetChanges && !assetChanges.kind) {
      return `You last did this ${when}. Run the tools again.`;
    }
    return `You last did this ${when}. Run the tools again. What is new gets marked, what is gone goes to the history.`;
  })();

  const freshBannerItems = Array.isArray(assetChanges?.items) ? assetChanges.items : [];
  // Until the finds are consolidated the list and its history don't have them, so nothing links there.
  const freshInList =
    assetChanges?.merged !== false && typeof ws.handleOpenAssetListModal === 'function';
  const freshShown = freshInList || !showAllFresh ? freshBannerItems.slice(0, 10) : freshBannerItems;
  const showFreshBanner = !isNested && Boolean(assetChanges?.kind) && freshTotal > 0;
  const nextFreshSec =
    assetChanges?.kind && freshTotal > 0
      ? nextLessonForFreshRound(assetChanges.kind, section.id, Boolean(assetChanges.merged), orderedSections)
      : null;
  const showFreshFooter =
    !isNested &&
    Boolean(assetChanges?.kind) &&
    Boolean(assetChanges?.all_ran) &&
    (freshGone > 0 || freshTotal > 0);

  const freshItemWhy = (it) => {
    if (it.tag === 'new') return 'No earlier scan had it';
    if (it.removed_at) return `You took this out on ${formatFreshDate(it.removed_at, { now })}`;
    if (it.gone_since) return `Was gone since ${formatFreshDate(it.gone_since, { now })}`;
    return 'Was missing from the previous scan';
  };

  // Nested workflow pages draw their own stacked hero header when unlocked/overridden.
  const showStandardHeader = !isNested || (isLocked && !isOverridden);

  return (
    <div className="af-section-pane" data-section={resolvedPath}>
      {unlockBanner}
      {ancestorCrumb}
      {showStandardHeader && (
        <SectionHeader
          section={section}
          workflow={containingWorkflow}
          ws={ws}
          lessonProgress={lessonProgress}
          hrefForSection={hrefForSibling}
        />
      )}

      {showOldLessonPrompt && (
        <p className="af-fresh-lesson-note" data-testid="fresh-lesson-stale-prompt">
          {oldLessonPromptText}
        </p>
      )}

      {isLocked && !isOverridden ? (
        <LockedStepPanel
          section={section}
          workflow={containingWorkflow}
          ws={ws}
          sectionLocks={sectionLocks}
          onOverride={() => setOverriddenKey(visitKey)}
          hrefForSection={hrefForSibling}
        />
      ) : isNested ? (
        Body ? (
          <SectionOffToolsProvider value={section.offTools || null}>
            <Body ws={ws} section={section} />
          </SectionOffToolsProvider>
        ) : null
      ) : (
        <div className="af-lesson-layout has-aside">
          <div className="af-lesson-main">
            {showFreshBanner && (
              <section
                className="af-fresh-banner"
                aria-label="New items found in this lesson"
                data-testid="fresh-lesson-banner"
              >
                <div className="af-fresh-banner-head">
                  <div className="af-fresh-banner-metric">
                    <span className="af-fresh-banner-num">
                      {formatCount((Number(assetChanges.new) || 0) > 0 ? Number(assetChanges.new) : Number(assetChanges.back) || 0)}
                    </span>
                    <span className="af-fresh-banner-noun">
                      {formatFreshCountTitle(
                        assetChanges.kind,
                        Number(assetChanges.new) || 0,
                        Number(assetChanges.back) || 0
                      ).replace(/^\d+\s+/, '')}
                    </span>
                  </div>
                  <div className="d-flex flex-wrap align-items-center gap-3">
                    {assetChanges.compared_with && (
                      <span className="af-fresh-banner-cmp">
                        {`Compared with ${formatFreshDate(assetChanges.compared_with, { now })}`}
                      </span>
                    )}
                    {freshInList && (
                      <button
                        type="button"
                        className="af-fresh-inline-link"
                        onClick={() =>
                          ws.handleOpenAssetListModal({ kind: assetChanges.kind, view: 'new' })
                        }
                      >
                        Show in the list
                      </button>
                    )}
                  </div>
                </div>
                {freshBannerItems.length > 0 && (
                  <ul className="af-fresh-banner-list">
                    {freshShown.map((it) => (
                      <li key={it.item} className="af-fresh-banner-row">
                        <span className={`af-fresh-tag af-fresh-tag--${it.tag === 'back' ? 'back' : 'new'}`}>
                          {it.tag === 'back' ? 'Back' : 'New'}
                        </span>
                        <span className="af-fresh-banner-name">{it.label || it.item}</span>
                        <span className="af-fresh-banner-why">
                          {freshItemWhy(it)}
                          {Array.isArray(it.found_by) && it.found_by.length > 0
                            ? ` \u00b7 ${formatFoundByList(it.found_by)}`
                            : ''}
                        </span>
                      </li>
                    ))}
                    {freshTotal > freshShown.length && (
                      <li className="af-fresh-banner-row">
                        {!freshInList && !showAllFresh && freshBannerItems.length > freshShown.length ? (
                          <button
                            type="button"
                            className="af-fresh-inline-link"
                            onClick={() => setShowAllFresh(true)}
                          >
                            {`Show ${formatCount(freshTotal - freshShown.length)} more`}
                          </button>
                        ) : (
                          <span className="af-fresh-banner-why">
                            {`and ${formatCount(freshTotal - freshShown.length)} more`}
                          </span>
                        )}
                      </li>
                    )}
                  </ul>
                )}
              </section>
            )}

            {Body ? (
              <SectionOffToolsProvider value={section.offTools || null}>
                <SectionMovedToolsProvider value={movedToolsCtx}>
                  <LessonStepProvider value={lessonStepCtxValue}>
                    <Body ws={ws} section={section} />
                  </LessonStepProvider>
                </SectionMovedToolsProvider>
              </SectionOffToolsProvider>
            ) : null}

            {Array.isArray(section.ownTools) && section.ownTools.length > 0 && (
              <div className="af-ct-own-tools-section">
                <CustomToolStepRows
                  targetId={targetId}
                  workflowId={section.sourceWorkflowId || containingWorkflow?.customWorkflowId || ''}
                  sectionId={section.id}
                  isCustomSection={false}
                  workflowKey={workflow.workflow}
                  toolRefs={section.ownTools}
                  lessonProgress={lessonProgress}
                  assetChanges={assetChanges}
                  onSetMark={runSetMark}
                  startIndex={(lessonProgress?.steps?.length || 0) - section.ownTools.length + 1}
                />
              </div>
            )}

            {showFreshFooter && (
              <section
                className="af-fresh-gone-footer"
                aria-label="What changed in this round"
                data-testid="fresh-lesson-gone-footer"
              >
                <div className="af-fresh-gone-copy">
                  <strong className="af-fresh-gone-title">
                    {freshGone > 0
                      ? `${formatCount(freshGone)} from last time ${freshGone === 1 ? 'is' : 'are'} gone`
                      : `All tools ran again`}
                  </strong>
                  <span className="af-fresh-gone-sub">
                    {freshGone > 0 && assetChanges.merged === false ? (
                      'Nothing was thrown away. They move to the history when you consolidate.'
                    ) : freshGone > 0 ? (
                      <>
                        {'Nothing was thrown away. '}
                        {typeof ws.handleOpenAssetListModal === 'function' ? (
                          <button
                            type="button"
                            className="af-fresh-inline-link"
                            onClick={() =>
                              ws.handleOpenAssetListModal({ kind: assetChanges.kind, view: 'gone' })
                            }
                          >
                            Open the history
                          </button>
                        ) : (
                          'Open the history'
                        )}
                        {` to see ${assetKindNoun(assetChanges.kind, freshGone)} that left.`}
                      </>
                    ) : (
                      <>
                        {'Nothing left since last time. '}
                        {freshInList && (
                          <button
                            type="button"
                            className="af-fresh-inline-link"
                            onClick={() =>
                              ws.handleOpenAssetListModal({ kind: assetChanges.kind, view: 'new' })
                            }
                          >
                            Show in the list
                          </button>
                        )}
                      </>
                    )}
                  </span>
                </div>
                {nextFreshSec && (
                  <a
                    href={hrefForSibling(nextFreshSec.id)}
                    className="af-ui-btn af-ui-btn--primary af-ui-btn--md"
                  >
                    {`Next: ${nextFreshSec.title}`}
                  </a>
                )}
              </section>
            )}

            {lessonProgress?.state === 'done' && !showFreshFooter && (
              <LessonEnd
                section={section}
                workflowKey={containingWorkflow.workflow}
                ws={ws}
                message={completeMessage}
                nextLabel={nextLabel}
                nextHref={nextHref}
              />
            )}
          </div>

          <UnderstandItPanel
            workflowKey={workflow.workflow}
            sectionId={section.id}
            onNavigateDoc={handleNavigateDoc}
          />
        </div>
      )}

      <Pager workflow={containingWorkflow} sectionId={section.id} hrefForSection={hrefForSibling} />
    </div>
  );
}
