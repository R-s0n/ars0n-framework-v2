import { Row, Col, Button } from 'react-bootstrap';
import { useAuth } from '../contexts/AuthContext';

function Ars0nFrameworkHeader({
  onSettingsClick,
  onExportClick,
  onImportClick,
  onToolsClick,
  onGlobalScansClick,
  onNotesClick,
  onKnowledgeBaseClick,
  onAccountSecurityClick,
  onTeamAdminClick,
  isGlobalScanRunning,
}) {
  const { user, isAdmin, logout } = useAuth();
  // When user is loaded from AuthProvider, gate admin-only import/export icons to admins.
  // When rendered standalone without an AuthProvider (unit tests), keep icons visible.
  const canAdminOps = !user || isAdmin;

  return (
    <header
      aria-label="Ars0n Framework navigation"
      className="pb-3 mb-4"
      style={{ borderBottom: '1px solid var(--af-border-hairline)' }}
    >
      <Row className="align-items-center g-2">
        <Col xs="auto" className="d-flex align-items-center gap-3">
          <img src="/images/logo.avif" alt="Ars0n Framework" style={{ height: '50px' }} />
        </Col>
        <Col xs="auto" className="ms-auto d-flex align-items-center justify-content-end flex-wrap gap-1">
          <Button
            variant="link"
            className="af-btn-icon af-header-icon-btn"
            onClick={() => window.open('https://www.youtube.com/@rs0n_live', '_blank', 'noopener,noreferrer')}
            title="YouTube Channel"
            aria-label="Open YouTube Channel"
          >
            <i className="bi bi-youtube" style={{ fontSize: '1.25rem' }} aria-hidden="true" />
          </Button>
          <Button
            variant="link"
            className="af-btn-icon af-header-icon-btn"
            onClick={() => window.open('https://github.com/R-s0n', '_blank', 'noopener,noreferrer')}
            title="GitHub Profile"
            aria-label="Open GitHub Profile"
          >
            <i className="bi bi-github" style={{ fontSize: '1.25rem' }} aria-hidden="true" />
          </Button>
          <Button
            variant="link"
            className="af-btn-icon af-header-icon-btn"
            onClick={() => window.open('https://coff.ee/rs0n.evolv3', '_blank', 'noopener,noreferrer')}
            title="Buy Me a Coffee"
            aria-label="Support on Buy Me a Coffee"
          >
            <i className="bi bi-cup-hot" style={{ fontSize: '1.25rem' }} aria-hidden="true" />
          </Button>

          <span
            aria-hidden="true"
            style={{ width: 1, height: 20, backgroundColor: 'var(--af-border-hairline)', margin: '0 4px' }}
          />

          {canAdminOps && (
            <Button
              variant="link"
              className="af-btn-icon af-header-icon-btn"
              onClick={onImportClick}
              title="Import Database"
              aria-label="Import Database"
            >
              <i className="bi bi-upload" style={{ fontSize: '1.2rem' }} aria-hidden="true" />
            </Button>
          )}
          {canAdminOps && (
            <Button
              variant="link"
              className="af-btn-icon af-header-icon-btn"
              onClick={onExportClick}
              title="Export Data"
              aria-label="Export Data"
            >
              <i className="bi bi-download" style={{ fontSize: '1.2rem' }} aria-hidden="true" />
            </Button>
          )}
          <Button
            variant="link"
            className="af-btn-icon af-header-icon-btn"
            onClick={onToolsClick}
            title="Tools & Utilities"
            aria-label="Open Tools and Utilities"
          >
            <i className="bi bi-tools" style={{ fontSize: '1.2rem' }} aria-hidden="true" />
          </Button>
          <Button
            variant="link"
            className={`af-btn-icon af-header-icon-btn ${isGlobalScanRunning ? 'is-active' : ''}`.trim()}
            onClick={onGlobalScansClick}
            title="Global Scans"
            aria-label="Open Global Scans"
          >
            <i className="bi bi-fire" style={{ fontSize: '1.25rem' }} aria-hidden="true" />
          </Button>
          <Button
            variant="link"
            className="af-btn-icon af-header-icon-btn"
            onClick={onNotesClick}
            title="Notes"
            aria-label="Open Notes"
          >
            <i className="bi bi-journal-text" style={{ fontSize: '1.2rem' }} aria-hidden="true" />
          </Button>
          <Button
            variant="link"
            className="af-btn-icon af-header-icon-btn"
            onClick={onSettingsClick}
            title="Settings"
            aria-label="Open Settings"
          >
            <i className="bi bi-gear" style={{ fontSize: '1.2rem' }} aria-hidden="true" />
          </Button>
          {onKnowledgeBaseClick && (
            <Button
              variant="link"
              className="af-btn-icon af-header-icon-btn"
              onClick={onKnowledgeBaseClick}
              title="Knowledge Base"
              aria-label="Open Knowledge Base"
            >
              <i className="bi bi-book" style={{ fontSize: '1.2rem' }} aria-hidden="true" />
            </Button>
          )}
          {isAdmin && onTeamAdminClick && (
            <Button
              variant="link"
              className="af-btn-icon af-header-icon-btn"
              onClick={onTeamAdminClick}
              title="Team, Invites & Audit Log"
              aria-label="Open Team Admin and Audit Log"
            >
              <i className="bi bi-people-fill" style={{ fontSize: '1.2rem' }} aria-hidden="true" />
            </Button>
          )}

          {onAccountSecurityClick && (
            <Button
              variant="link"
              className="af-header-icon-btn d-inline-flex align-items-center gap-2 text-decoration-none px-2 py-1 ms-1"
              style={{
                backgroundColor: 'var(--af-surface-panel)',
                border: '1px solid var(--af-border-hairline)',
                borderRadius: 'var(--af-radius-md)',
                color: 'var(--af-text)',
                fontSize: '0.82rem',
              }}
              onClick={onAccountSecurityClick}
              title="Account Security, Passkeys & Extension Pairing"
              aria-label="Open Account Security"
            >
              <i className="bi bi-shield-lock" style={{ fontSize: '1.1rem', color: 'var(--af-text-secondary)' }} aria-hidden="true" />
              {user && (
                <>
                  <span>{user.display_name || user.email}</span>
                  {isAdmin && (
                    <span
                      style={{
                        fontSize: '0.68rem',
                        fontWeight: 600,
                        padding: '1px 6px',
                        borderRadius: 'var(--af-radius-xs)',
                        backgroundColor: 'var(--af-danger-bg)',
                        color: 'var(--af-danger-text)',
                      }}
                    >
                      Admin
                    </span>
                  )}
                </>
              )}
            </Button>
          )}
          {user && (
            <Button
              variant="link"
              className="af-btn-icon af-header-icon-btn"
              onClick={logout}
              title="Sign Out"
              aria-label="Sign Out"
            >
              <i className="bi bi-box-arrow-right" style={{ fontSize: '1.2rem' }} aria-hidden="true" />
            </Button>
          )}
        </Col>
      </Row>
    </header>
  );
}

export default Ars0nFrameworkHeader;
