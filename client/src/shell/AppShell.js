import React, { lazy, Suspense, useLayoutEffect, useRef } from 'react';
import { ErrorBanner, LoadingState } from '../components/ui';
import { workflowForTargetType } from '../data/targetTypes';
import { useWorkspace } from '../workspace/WorkspaceContext';
import { getWorkflow } from '../workspace/sections';
import EmptyWorkspace from '../workspace/EmptyWorkspace';
import TargetsPage from '../workspace/TargetsPage';
import GlobalScansPage from '../workspace/GlobalScansPage';
import AddTargetMethodChooser from '../workspace/AddTargetMethodChooser';
import useKeyMetrics from '../workspace/keyMetrics/useKeyMetrics';
import Toolbar from './Toolbar';
import TargetBar from './TargetBar';
import KeyMetricsBar from './KeyMetricsBar';
import WorkflowRail from './WorkflowRail';
import ActivityDrawer from './ActivityDrawer';
import HelpPanel from './HelpPanel';
import SystemNotices from './SystemNotices';
import { HelpPanelProvider, useOptionalHelpPanel } from '../contexts/HelpPanelContext';
import { serializeHashRoute } from './useHashRoute';
import { useResizablePane } from './useResizablePane';

const KnowledgeBasePage = lazy(() => import('../workspace/KnowledgeBasePage'));
const DocsPage = lazy(() => import('../workspace/DocsPage'));
const ToolsPage = lazy(() => import('../workspace/ToolsPage'));
const ActivityPage = lazy(() => import('../activity/ActivityPage'));
const AiModePage = lazy(() => import('../activity/AiModePage'));
const WorkflowsPage = lazy(() => import('../workspace/WorkflowsPage'));
const WorkflowEditorPage = lazy(() => import('../workspace/WorkflowEditorPage'));
const LibraryPage = lazy(() => import('../workspace/LibraryPage'));
const AddCustomToolPage = lazy(() => import('../workspace/AddCustomToolPage'));
const AutoScanConfigModal = lazy(() => import('../modals/autoScanConfigModal'));

// The target bar grows when its buttons wrap, and everything that sticks below it needs its real height.
function useTargetBarHeight(shellRef, hasTargetBar) {
  useLayoutEffect(() => {
    const shell = shellRef.current;
    const bar = hasTargetBar ? shell?.querySelector(':scope > .af-targetbar') : null;
    if (!bar) return undefined;
    const measure = () => shell.style.setProperty('--target-bar-h', `${bar.getBoundingClientRect().height}px`);
    measure();
    const observer = typeof ResizeObserver === 'undefined' ? null : new ResizeObserver(measure);
    observer?.observe(bar);
    return () => {
      observer?.disconnect();
      shell.style.removeProperty('--target-bar-h');
    };
  }, [shellRef, hasTargetBar]);
}

/**
 * Top-level workspace frame (BUILD-SPEC 1.4).
 * Renders skip link, 60px Toolbar, TargetBar, key metrics row, sticky WorkflowRail, and single-section pane.
 */
export default function AppShell(props) {
  return (
    <HelpPanelProvider>
      <AppShellInner {...props} />
    </HelpPanelProvider>
  );
}

function AppShellInner({
  route,
  navigate,
  lastWorkspaceHash,
  children = null,
  activitySlot = null,
  drawerSlot = null,
  toolsInitialUrls = '',
  onToolsInitialUrlsUsed,
  settingsOpen = false,
}) {
  const ws = useWorkspace();
  const helpPanel = useOptionalHelpPanel();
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
  const activeWorkflowDef = ws.activeWorkflowDef || (activeWorkflowKey ? getWorkflow(activeWorkflowKey) : null);
  const brandHref = activeWorkflowKey
    ? serializeHashRoute({ view: 'workspace', workflow: activeWorkflowKey, sectionId: 'overview', targetId: activeTarget?.id })
    : '#/';
  const workspaceHref = lastWorkspaceHash?.current || brandHref;

  const isEmpty = targetsLoaded && !targetsLoadError && !hasTargets;
  const isError = targetsLoaded && targetsLoadError;
  const isLoading = !targetsLoaded;
  const isGlobalScans = route?.view === 'global-scans';
  const isKnowledgeBase = route?.view === 'knowledge-base';
  const isDocs = route?.view === 'docs';
  const isTools = route?.view === 'tools';
  const isWorkflows = route?.view === 'workflows';
  const isLibrary = route?.view === 'library';
  const isActivity = route?.view === 'activity';
  const isAi = route?.view === 'ai';
  const showRail = !isLoading && !isError && !isEmpty && !isGlobalScans && !isKnowledgeBase && !isDocs && !isTools && !isWorkflows && !isLibrary && !isActivity && !isAi && route?.view !== 'targets' && Boolean(activeWorkflowDef);
  const helpOpen = Boolean(helpPanel?.open) && !isDocs;
  const sectionId = route?.sectionId || 'overview';
  const keyMetrics = useKeyMetrics(ws, activeWorkflowDef, sectionId, { enabled: showRail });
  const shellRef = useRef(null);
  useTargetBarHeight(shellRef, !isAi);

  const helpWidthRef = useRef(432);
  const railPane = useResizablePane({
    storageKey: 'ars0n.layout.railWidth',
    defaultWidth: 320,
    minWidth: 220,
    maxWidth: 440,
    side: 'left',
    getDynamicMax: () => {
      if (typeof window === 'undefined') return 440;
      const helpReserve = helpOpen && window.innerWidth >= 1280 ? helpWidthRef.current : 0;
      return window.innerWidth - helpReserve - 420;
    },
  });
  const helpPane = useResizablePane({
    storageKey: 'ars0n.layout.helpWidth',
    defaultWidth: 432,
    minWidth: 320,
    maxWidth: 640,
    side: 'right',
    getDynamicMax: () => {
      if (typeof window === 'undefined') return 640;
      if (window.innerWidth < 1280) return window.innerWidth - 64;
      const railReserve = showRail ? railPane.width : 0;
      return window.innerWidth - railReserve - 420;
    },
  });
  helpWidthRef.current = helpPane.width;

  const workStyle = {
    '--workspace-rail-w': `${railPane.width}px`,
    '--help-w': `${helpPane.width}px`,
  };

  const workDataView = isGlobalScans || isKnowledgeBase || isDocs || isTools || isWorkflows || isLibrary || isActivity
    ? route.view
    : isEmpty || isLoading || isError
      ? 'empty'
      : route?.view === 'targets'
        ? 'targets'
        : 'workspace';

  let paneContent = null;
  if (isLibrary) {
    const sub = String(route?.sectionId || '');
    const isAddTool = sub === 'add-tool';
    const editToolId = sub.startsWith('tools/') ? sub.slice(6) : null;
    paneContent = isAddTool || editToolId ? (
      <Suspense fallback={<LoadingState message="Loading tool editor…" />}>
        <AddCustomToolPage
          toolId={editToolId}
          onBack={() => navigate?.('#/library')}
          onSaved={() => navigate?.('#/library')}
        />
      </Suspense>
    ) : (
      <Suspense fallback={<LoadingState message="Loading library…" />}>
        <LibraryPage
          onAddTool={() => navigate?.('#/library/add-tool')}
          onEditTool={(id) => navigate?.(`#/library/tools/${encodeURIComponent(id)}`)}
        />
      </Suspense>
    );
  } else if (isWorkflows) {
    paneContent = route?.sectionId ? (
      <Suspense fallback={<LoadingState message="Loading workflow editor…" />}>
        <WorkflowEditorPage
          workflowId={route.sectionId}
          onBack={() => navigate?.('#/workflows')}
          onOpenEditor={(id) => navigate?.(serializeHashRoute({ view: 'workflows', sectionId: id }))}
        />
      </Suspense>
    ) : (
      <Suspense fallback={<LoadingState message="Loading workflows…" />}>
        <WorkflowsPage
          onOpenEditor={(id) => navigate?.(serializeHashRoute({ view: 'workflows', sectionId: id }))}
        />
      </Suspense>
    );
  } else if (isKnowledgeBase) {
    // The same files whatever is selected, so it does not wait for the target list.
    paneContent = (
      <Suspense fallback={<LoadingState message="Loading knowledge base…" />}>
        <KnowledgeBasePage
          articlePath={route.sectionId}
          onOpenArticle={(path) => navigate?.(serializeHashRoute({ view: 'knowledge-base', sectionId: path }))}
        />
      </Suspense>
    );
  } else if (isDocs) {
    paneContent = (
      <Suspense fallback={<LoadingState message="Loading documentation…" />}>
        <DocsPage
          docPath={route.sectionId}
          headingId={route.headingId || null}
          errorId={route.errorId || null}
          onNavigateDoc={(p, opts = {}) =>
            navigate?.(
              serializeHashRoute({
                view: 'docs',
                sectionId: p || null,
                headingId: opts.heading || null,
                errorId: opts.errorId || null,
              })
            )
          }
        />
      </Suspense>
    );
  } else if (isTools) {
    paneContent = (
      <Suspense fallback={<LoadingState message="Loading tools…" />}>
        <ToolsPage initialUrls={toolsInitialUrls} onInitialUrlsUsed={onToolsInitialUrlsUsed} />
      </Suspense>
    );
  } else if (isActivity) {
    paneContent = (
      <Suspense fallback={<LoadingState message="Loading activity…" />}>
        <ActivityPage />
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

  // AI mode takes the whole window: no toolbar, no target bar, no rail.
  if (isAi) {
    return (
      <div className="af-shell" data-bs-theme="dark">
        <SystemNotices settingsOpen={settingsOpen} />
        <Suspense fallback={<LoadingState message="Loading AI mode…" />}>
          <AiModePage exitHref={workspaceHref || '#/'} />
        </Suspense>
      </div>
    );
  }

  return (
    <div className="af-shell" data-bs-theme="dark" ref={shellRef}>
      <a className="af-skip-link" href="#af-main">
        Skip to content
      </a>

      <Toolbar
        view={route?.view || 'workspace'}
        brandHref={brandHref}
        workspaceHref={workspaceHref}
        onOpenNotes={() => setShowNotesModal(true)}
        onOpenSettings={() => handleOpenSettingsModal()}
        onOpenAccountSecurity={() => setShowAccountSecurityModal(true)}
        onOpenTeamAdmin={() => setShowTeamAdminModal(true)}
        onToggleHelp={isDocs ? null : () => helpPanel?.toggleHelp()}
        helpOpen={Boolean(helpPanel?.open) && !isDocs}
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
        targetProgress={ws.targetProgress || null}
        onSelectTarget={selectTarget}
        onAddTarget={handleOpen}
        showAutoScanHistoryAndConfigure={false}
      />

      <KeyMetricsBar items={keyMetrics} />

      <SystemNotices settingsOpen={settingsOpen} />

      <div
        className={`af-work${showRail ? '' : ' af-work--single'}${helpOpen ? ' has-help-panel' : ''}`}
        style={workStyle}
        data-view={workDataView}
      >
        {showRail && (
          <WorkflowRail
            workflow={activeWorkflowDef}
            sectionId={sectionId}
            ws={ws}
            onNavigate={navigate}
            lockedSections={ws.sectionLocks}
            freshlyUnlocked={ws.freshlyUnlockedSections}
            progress={ws.targetProgress || null}
            hrefForSection={ws.hrefForSection}
            resizeHandleProps={railPane.handleProps}
          />
        )}
        <main id="af-main" className="af-pane" tabIndex={-1}>
          {paneContent}
        </main>
        <HelpPanel
          route={route}
          activeWorkflowDef={activeWorkflowDef}
          onNavigate={navigate}
          onOpenSettings={(tab) => handleOpenSettingsModal?.(tab)}
          resizeHandleProps={helpPane.handleProps}
        />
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
