import React, { useEffect, useMemo, useState } from 'react';
import { useWorkspace } from './WorkspaceContext';
import { useOptionalTargetProgress } from './useTargetProgress';
import OverviewPane from './overview/OverviewPane';
import SectionHeader from '../shell/SectionHeader';
import Pager from '../shell/Pager';
import { LessonCompleteBanner, UnderstandItPanel } from '../components/ui';
import { showToast } from '../components/ui/ToastProvider';
import { LockedStepPanel, UnlockBanner } from './shared/LockedStepPanel';
import { SectionOffToolsProvider } from '../contexts/SectionOffToolsContext';
import { LessonStepProvider } from '../contexts/LessonStepContext';
import { getLessonText } from '../data/lessonText';
import { displayIndex, headlineOf, orderSections } from './sections/derive';
import { serializeHashRoute } from '../shell/useHashRoute';

/**
 * Renders either the workflow Overview or one routed lesson inside the shell pane.
 * Wires server-computed LessonProgress into SectionHeader, LessonStepProvider,
 * LessonCompleteBanner (role="status"), and the right-hand UnderstandItPanel.
 */
export default function WorkflowPane({ workflow, overviewExtra = null, hrefForSection = null }) {
  const ws = useWorkspace();
  const progressCtx = useOptionalTargetProgress();
  const progress = progressCtx?.progress || ws?.targetProgress || null;
  const [overriddenKey, setOverriddenKey] = useState(null);

  const sectionId = ws.route?.sectionId || 'overview';
  const targetId = ws.activeTarget?.id || '';
  const visitKey = `${targetId}:${sectionId}`;
  const resolvedHrefForSection = hrefForSection || ws.hrefForSection || null;

  useEffect(() => {
    setOverriddenKey(null);
  }, [visitKey]);

  const orderedSections = useMemo(
    () => (workflow ? orderSections(workflow.sections || []) : []),
    [workflow]
  );

  const section = useMemo(
    () => (sectionId === 'overview' ? null : (workflow?.sections || []).find((s) => s.id === sectionId) || null),
    [workflow, sectionId]
  );

  const lessonProgress = useMemo(() => {
    if (!section || !progress?.lessons) return null;
    return progress.lessons.find((l) => l.path === section.id) || null;
  }, [section, progress]);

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

    const setMark = async (stepKey, state) => {
      const fn = progressCtx?.setMark || ws?.setProgressMark;
      if (typeof fn !== 'function') return null;
      try {
        return await fn({ step: stepKey, item: '', state });
      } catch (err) {
        showToast({ variant: 'danger', title: err?.message || 'Could not update step progress' });
        return null;
      }
    };

    return {
      active: true,
      workflowKey: workflow.workflow,
      sectionId: section.id,
      lessonProgress,
      stepsByKey,
      stepsByTool,
      nextStepKey,
      setMark,
      markingStep: progressCtx?.markingStep || null,
    };
  }, [section, workflow, lessonProgress, progressCtx, ws]);

  if (!workflow) return null;

  const unlockedIds = Array.isArray(ws.freshlyUnlockedIds) ? ws.freshlyUnlockedIds : [];
  const unlockBanner = (
    <UnlockBanner
      workflow={workflow}
      unlockedIds={unlockedIds}
      currentSectionId={sectionId}
      onDismiss={ws.dismissUnlockedSection}
      hrefForSection={resolvedHrefForSection}
    />
  );

  if (sectionId === 'overview' || !section) {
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

  const sectionLocks = ws.sectionLocks || {};
  const isLocked = Boolean(
    (lessonProgress ? lessonProgress.locked : sectionLocks[section.id]?.locked)
  );
  const isOverridden = overriddenKey === visitKey;
  const isNested = section.kind === 'workflow' || Boolean(lessonProgress?.nested);
  const Body = section.Body;

  const hrefFor = (secId) =>
    typeof resolvedHrefForSection === 'function'
      ? resolvedHrefForSection(secId)
      : `#/${workflow.workflow}/${secId}`;

  // Determine the next open lesson after this one for the "Lesson complete" green panel.
  const nextSectionAfter = (() => {
    if (!lessonProgress || lessonProgress.state !== 'done' || isNested) return null;
    const lpByPath = new Map((progress?.lessons || []).map((l) => [l.path, l]));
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
  const completeMessage =
    !isNested && lessonProgress?.state === 'done' && lessonCopy?.won
      ? lessonCopy.won(typeof hl?.value === 'number' ? hl.value : 0)
      : '';
  const nextSectionIdx = nextSectionAfter ? displayIndex(nextSectionAfter, workflow) : '';
  const nextLabel = nextSectionAfter
    ? `Next: ${nextSectionIdx ? `${nextSectionIdx} ` : ''}${nextSectionAfter.title}`
    : '';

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

  // Nested workflow pages draw their own stacked hero header when unlocked/overridden.
  const showStandardHeader = !isNested || (isLocked && !isOverridden);

  return (
    <div className="af-section-pane" data-section={section.id}>
      {unlockBanner}
      {showStandardHeader && (
        <SectionHeader
          section={section}
          workflow={workflow}
          ws={ws}
          lessonProgress={lessonProgress}
          hrefForSection={resolvedHrefForSection}
        />
      )}

      {isLocked && !isOverridden ? (
        <LockedStepPanel
          section={section}
          workflow={workflow}
          ws={ws}
          sectionLocks={sectionLocks}
          onOverride={() => setOverriddenKey(visitKey)}
          hrefForSection={resolvedHrefForSection}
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
            {Body ? (
              <SectionOffToolsProvider value={section.offTools || null}>
                <LessonStepProvider value={lessonStepCtxValue}>
                  <Body ws={ws} section={section} />
                </LessonStepProvider>
              </SectionOffToolsProvider>
            ) : null}

            {lessonProgress?.state === 'done' && (
              <LessonCompleteBanner
                message={completeMessage}
                nextLabel={nextLabel}
                nextHref={nextSectionAfter ? hrefFor(nextSectionAfter.id) : ''}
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

      <Pager workflow={workflow} sectionId={section.id} hrefForSection={resolvedHrefForSection} />
    </div>
  );
}
