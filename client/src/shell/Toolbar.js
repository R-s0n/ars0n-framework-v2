import React from 'react';
import { useAuth } from '../contexts/AuthContext';
import ToolbarMenu from './ToolbarMenu';

/**
 * 60px top workspace toolbar (BUILD-SPEC 1.6).
 * Closed navigation list: Workspace, Global scans, Knowledge base; Activity (1b), Notes, Tools link,
 * Settings, and Account menu.
 */
export default function Toolbar({
  view = 'workspace',
  brandHref = '#/',
  workspaceHref = '#/',
  onOpenNotes,
  onOpenSettings,
  onOpenAccountSecurity,
  onOpenTeamAdmin,
  onOpenImport,
  onOpenExport,
  interimGlobalScanRunning = false,
  activitySlot = null,
}) {
  const { user, isAdmin, logout } = useAuth();
  const canAdminOps = !user || isAdmin;
  const workspaceCurrent = view === 'workspace' || view === 'targets';

  return (
    <header className="af-toolbar" aria-label="Ars0n Framework">
      <a className="af-tb-brand" href={brandHref}>
        <img src="/images/logo.avif" alt="" className="af-tb-logo" width="32" height="32" />
        <span className="af-tb-brand-text">Ars0n Framework</span>
      </a>

      <nav className="af-tb-nav" aria-label="Main">
        <a
          className="af-tb-link"
          href={workspaceHref || '#/'}
          aria-current={workspaceCurrent ? 'page' : undefined}
        >
          Workspace
        </a>
        <a
          className="af-tb-link"
          href="#/global-scans"
          aria-current={view === 'global-scans' ? 'page' : undefined}
        >
          {interimGlobalScanRunning && (
            <span className="af-tb-spin" aria-hidden="true" />
          )}
          <span>Global scans</span>
        </a>
        <a
          className="af-tb-link"
          href="#/knowledge-base"
          aria-current={view === 'knowledge-base' ? 'page' : undefined}
        >
          Knowledge base
        </a>
      </nav>

      <span className="af-tb-spacer" />

      <div className="af-tb-right">
        {activitySlot}

        <button
          type="button"
          className="af-tb-btn"
          onClick={onOpenNotes}
        >
          Notes
        </button>

        <a
          className="af-tb-link af-tb-tools-link"
          href="#/tools"
          aria-current={view === 'tools' ? 'page' : undefined}
        >
          Tools
        </a>

        <button
          type="button"
          className="af-tb-btn af-tb-icon-btn"
          aria-label="Settings"
          title="Settings"
          onClick={onOpenSettings}
        >
          <i className="bi bi-gear" aria-hidden="true" />
        </button>

        <ToolbarMenu
          user={user}
          isAdmin={isAdmin}
          canAdminOps={canAdminOps}
          workspaceHref={workspaceHref}
          onOpenImport={onOpenImport}
          onOpenExport={onOpenExport}
          onOpenAccountSecurity={onOpenAccountSecurity}
          onOpenTeamAdmin={onOpenTeamAdmin}
          onSignOut={logout}
        />
      </div>
    </header>
  );
}
