import React, { lazy, Suspense } from 'react';
import { ErrorBanner, LoadingState } from '../components/ui';
import { workflowForTargetType } from '../data/targetTypes';
import { useWorkspace } from '../workspace/WorkspaceContext';
import { getWorkflow } from '../workspace/sections';
import EmptyWorkspace from '../workspace/EmptyWorkspace';
import TargetsPage from '../workspace/TargetsPage';
import GlobalScansPage from '../workspace/GlobalScansPage';
import AddTargetMethodChooser from '../workspace/AddTargetMethodChooser';
import Toolbar from './Toolbar';
import TargetBar from './TargetBar';
import WorkflowRail from './WorkflowRail';
import ActivityDrawer from './ActivityDrawer';
import { serializeHashRoute } from './useHashRoute';

const KnowledgeBasePage = lazy(() => import('../workspace/KnowledgeBasePage'));
const ToolsPage = lazy(() => import('../workspace/ToolsPage'));
const AutoScanConfigModal = lazy(() => import('../modals/autoScanConfigModal'));

/**
 * Top-level workspace frame (BUILD-SPEC 1.4).
 * Renders skip link, 60px Toolbar, 56px TargetBar, sticky WorkflowRail, and single-section pane.
 */
export default function AppShell({
  route,
  navigate,
  lastWorkspaceHash,
  children = null,
  activitySlot = null,
  drawerSlot = null,
  toolsInitialUrls = '',
  onToolsInitialUrlsUsed,
}) {
  const ws = useWorkspace();
  const {
    targetsLoaded,
    targetsLoadError,
    scopeTargets,
    activeTarget,
    autoScan,
    isWildfireRunning,
    fetchScopeTargets,
    handleOpen,
    selectTarget,
    handleOpenSettingsModal,
    setShowNotesModal,
    setShowAccountSecurityModal,
    setShowTeamAdminModal,
    methodChooserIntent,
    setMethodChooserIntent,
  } = ws;

  const hasTargets = Array.isArray(scopeTargets) && scopeTargets.length > 0;
  const activeWorkflowKey = activeTarget ? workflowForTargetType(activeTarget.type) : null;
  const activeWorkflowDef = activeWorkflowKey ? getWorkflow(activeWorkflowKey) : null;
  const brandHref = activeWorkflowKey ? `#/${activeWorkflowKey}/overview` : '#/';
  const workspaceHref = lastWorkspaceHash?.current || brandHref;

  const isEmpty = targetsLoaded && !targetsLoadError && !hasTargets;
  const isError = targetsLoaded && targetsLoadError;
  const isLoading = !targetsLoaded;
  const isGlobalScans = route?.view === 'global-scans';
  const isKnowledgeBase = route?.view === 'knowledge-base';
  const isTools = route?.view === 'tools';
  const showRail = !isLoading && !isError && !isEmpty && !isGlobalScans && !isKnowledgeBase && !isTools && route?.view !== 'targets' && Boolean(activeWorkflowDef);

  const workDataView = isGlobalScans || isKnowledgeBase || isTools
    ? route.view
    : isEmpty || isLoading || isError
      ? 'empty'
      : route?.view === 'targets'
        ? 'targets'
        : 'workspace';

  let paneContent = null;
  if (isKnowledgeBase) {
    // The same files whatever is selected, so it does not wait for the target list.
    paneContent = (
      <Suspense fallback={<LoadingState message="Loading knowledge base…" />}>
        <KnowledgeBasePage
          articlePath={route.sectionId}
          onOpenArticle={(path) => navigate?.(serializeHashRoute({ view: 'knowledge-base', sectionId: path }))}
        />
      </Suspense>
    );
  } else if (isTools) {
    paneContent = (
      <Suspense fallback={<LoadingState message="Loading tools…" />}>
        <ToolsPage initialUrls={toolsInitialUrls} onInitialUrlsUsed={onToolsInitialUrlsUsed} />
      </Suspense>
    );
  } else if (isLoading) {
    paneContent = <LoadingState message="Loading scope targets…" />;
  } else if (isError) {
    paneContent = (
      <ErrorBanner
        error="Couldn't load scope targets."
        onRetry={fetchScopeTargets}
      />
    );
  } else if (isGlobalScans) {
    paneContent = <GlobalScansPage />;
  } else if (isEmpty) {
    paneContent = (
      <EmptyWorkspace
        onAddTarget={handleOpen}
        onOpenMethodChooser={(intent) => setMethodChooserIntent(intent)}
      />
    );
  } else if (route?.view === 'targets') {
    paneContent = <TargetsPage />;
  } else {
    paneContent = children;
  }

  return (
    <div className="af-shell" data-bs-theme="dark">
      <a className="af-skip-link" href="#af-main">
        Skip to content
      </a>

      <Toolbar
        view={route?.view || 'workspace'}
        brandHref={brandHref}
        workspaceHref={workspaceHref}
        onOpenNotes={() => setShowNotesModal(true)}
        onOpenSettings={handleOpenSettingsModal}
        onOpenAccountSecurity={() => setShowAccountSecurityModal(true)}
        onOpenTeamAdmin={() => setShowTeamAdminModal(true)}
        activitySlot={activitySlot}
      />

      <TargetBar
        targetsLoaded={targetsLoaded}
        activeTarget={activeTarget}
        hasTargets={hasTargets}
        scopeTargets={scopeTargets}
        view={route?.view || 'workspace'}
        autoScan={autoScan}
        isWildfireRunning={isWildfireRunning}
        onSelectTarget={selectTarget}
        onAddTarget={handleOpen}
        showAutoScanHistoryAndConfigure={false}
      />

      <div
        className={`af-work${showRail ? '' : ' af-work--single'}`}
        data-view={workDataView}
      >
        {showRail && (
          <WorkflowRail
            workflow={activeWorkflowDef}
            sectionId={route?.sectionId || 'overview'}
            ws={ws}
            onNavigate={navigate}
            lockedSections={ws.sectionLocks}
            freshlyUnlocked={ws.freshlyUnlockedSections}
          />
        )}
        <main id="af-main" className="af-pane" tabIndex={-1}>
          {paneContent}
        </main>
      </div>

      {drawerSlot !== null ? drawerSlot : <ActivityDrawer />}

      <AddTargetMethodChooser
        show={Boolean(methodChooserIntent)}
        initialIntent={methodChooserIntent || 'file'}
        onClose={() => setMethodChooserIntent(null)}
        ws={ws}
      />

      {autoScan?.showConfigModal && (
        <Suspense fallback={null}>
          <AutoScanConfigModal
            show={autoScan.showConfigModal}
            handleClose={() => autoScan.setShowConfigModal(false)}
            config={autoScan.config}
            onSave={autoScan.handleConfigSaved}
            loading={false}
          />
        </Suspense>
      )}
    </div>
  );
}
