import React, { lazy, Suspense } from 'react';
import { ErrorBanner, LoadingState } from '../components/ui';
import { workflowForTargetType } from '../data/targetTypes';
import { useWorkspace } from '../workspace/WorkspaceContext';
import EmptyWorkspace from '../workspace/EmptyWorkspace';
import AddTargetMethodChooser from '../workspace/AddTargetMethodChooser';
import Toolbar from './Toolbar';
import TargetBar from './TargetBar';

const AutoScanConfigModal = lazy(() => import('../modals/autoScanConfigModal'));

/**
 * Top-level workspace frame (BUILD-SPEC 1.4).
 * Renders skip link, 60px Toolbar, 56px TargetBar, work area, and pane.
 * Interim prop `legacyWorkflow` renders the existing workflow scroll until Area 1c extracts sections.
 */
export default function AppShell({
  route,
  navigate,
  lastWorkspaceHash,
  legacyWorkflow = null,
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
    isSlowburnRunning,
    fetchScopeTargets,
    handleOpen,
    handleActiveModalOpen,
    handleOpenSettingsModal,
    handleOpenImportModal,
    handleOpenExportModal,
    setShowNotesModal,
    setShowAccountSecurityModal,
    setShowTeamAdminModal,
    methodChooserIntent,
    setMethodChooserIntent,
  } = ws;

  const hasTargets = Array.isArray(scopeTargets) && scopeTargets.length > 0;
  const brandHref = activeTarget
    ? `#/${workflowForTargetType(activeTarget.type)}/overview`
    : '#/';
  const workspaceHref = lastWorkspaceHash?.current || brandHref;

  const isEmpty = targetsLoaded && !targetsLoadError && !hasTargets;
  const workDataView = isEmpty
    ? 'empty'
    : route?.view === 'targets'
      ? 'targets'
      : 'workspace';

  let paneContent = null;
  if (!targetsLoaded) {
    paneContent = <LoadingState message="Loading scope targets…" />;
  } else if (targetsLoadError) {
    paneContent = (
      <ErrorBanner
        message="Couldn't load scope targets."
        onRetry={fetchScopeTargets}
      />
    );
  } else if (!hasTargets) {
    paneContent = (
      <EmptyWorkspace
        onAddTarget={handleOpen}
        onOpenMethodChooser={(intent) => setMethodChooserIntent(intent)}
      />
    );
  } else {
    paneContent = legacyWorkflow ?? children;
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
        onOpenImport={handleOpenImportModal}
        onOpenExport={handleOpenExportModal}
        interimGlobalScanRunning={!activitySlot && (isWildfireRunning || isSlowburnRunning)}
        activitySlot={activitySlot}
      />

      <TargetBar
        targetsLoaded={targetsLoaded}
        activeTarget={activeTarget}
        hasTargets={hasTargets}
        view={route?.view || 'workspace'}
        autoScan={autoScan}
        isWildfireRunning={isWildfireRunning}
        onSwitchTarget={handleActiveModalOpen}
        onAddTarget={handleOpen}
        showAutoScanHistoryAndConfigure
      />

      <div className="af-work af-work--single" data-view={workDataView}>
        <main id="af-main" className="af-pane" tabIndex={-1}>
          {paneContent}
        </main>
      </div>

      {drawerSlot}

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
