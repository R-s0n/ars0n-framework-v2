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
  const showRail = !isLoading && !isError && !isEmpty && !isGlobalScans && route?.view !== 'targets' && Boolean(activeWorkflowDef);

  const workDataView = isGlobalScans
    ? 'global-scans'
    : isEmpty || isLoading || isError
      ? 'empty'
      : route?.view === 'targets'
        ? 'targets'
        : 'workspace';

  let paneContent = null;
  if (isLoading) {
    paneContent = <LoadingState message="Loading scope targets\u2026" />;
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

  const handleToggleTargetsView = () => {
    if (route?.view === 'targets') {
      navigate?.(lastWorkspaceHash?.current || brandHref);
    } else {
      navigate?.('#/targets');
    }
  };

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
        view={route?.view || 'workspace'}
        autoScan={autoScan}
        isWildfireRunning={isWildfireRunning}
        onSwitchTarget={handleToggleTargetsView}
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
