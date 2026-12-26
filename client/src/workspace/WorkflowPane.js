import React, { useEffect, useState } from 'react';
import { useWorkspace } from './WorkspaceContext';
import OverviewPane from './overview/OverviewPane';
import SectionHeader from '../shell/SectionHeader';
import Pager from '../shell/Pager';
import { LockedStepPanel, UnlockBanner } from './shared/LockedStepPanel';
import { SectionOffToolsProvider } from '../contexts/SectionOffToolsContext';

/**
 * Renders either the workflow Overview or one routed section inside the shell pane (BUILD-SPEC 1.15.5).
 */
export default function WorkflowPane({ workflow, overviewExtra = null, hrefForSection = null }) {
  const ws = useWorkspace();
  const [overriddenKey, setOverriddenKey] = useState(null);

  const sectionId = ws.route?.sectionId || 'overview';
  const targetId = ws.activeTarget?.id || '';
  const visitKey = `${targetId}:${sectionId}`;
  const resolvedHrefForSection = hrefForSection || ws.hrefForSection || null;

  // Reset per-visit override whenever the step or target changes
  useEffect(() => {
    setOverriddenKey(null);
  }, [visitKey]);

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

  if (sectionId === 'overview') {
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

  const section = (workflow.sections || []).find((s) => s.id === sectionId) || null;
  if (!section) {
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
  const isLocked = Boolean(sectionLocks[section.id]?.locked);
  const isOverridden = overriddenKey === visitKey;
  const Body = section.Body;

  return (
    <div className="af-section-pane" data-section={section.id}>
      {unlockBanner}
      <SectionHeader
        section={section}
        workflow={workflow}
        ws={ws}
        hrefForSection={resolvedHrefForSection}
      />
      {isLocked && !isOverridden ? (
        <LockedStepPanel
          section={section}
          workflow={workflow}
          ws={ws}
          sectionLocks={sectionLocks}
          onOverride={() => setOverriddenKey(visitKey)}
          hrefForSection={resolvedHrefForSection}
        />
      ) : Body ? (
        <SectionOffToolsProvider value={section.offTools || null}>
          <Body ws={ws} section={section} />
        </SectionOffToolsProvider>
      ) : null}
      <Pager workflow={workflow} sectionId={section.id} hrefForSection={resolvedHrefForSection} />
    </div>
  );
}
