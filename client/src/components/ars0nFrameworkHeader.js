import { Row, Col, Button, Badge } from 'react-bootstrap';
import { useAuth } from '../contexts/AuthContext';

function Ars0nFrameworkHeader({
  onSettingsClick,
  onExportClick,
  onImportClick,
  onToolsClick,
  onGlobalScansClick,
  onNotesClick,
  onAccountSecurityClick,
  onTeamAdminClick,
  isGlobalScanRunning,
}) {
  const { user, isAdmin, logout } = useAuth();
  // When user is loaded from AuthProvider, gate admin-only import/export icons to admins.
  // When rendered standalone without an AuthProvider (unit tests), keep icons visible.
  const canAdminOps = !user || isAdmin;

  return (
    <Row className="align-items-center mb-3">
      <Col xs="auto">
        <img src="/images/logo.avif" alt="Logo" style={{ height: '60px' }} />
      </Col>
      <Col xs="auto" className="ms-auto d-flex align-items-center justify-content-end gap-1">
        <Button 
          variant="link" 
          className="text-white p-1"
          onClick={() => window.open('https://www.youtube.com/@rs0n_live', '_blank')}
          title="YouTube Channel"
        >
          <i className="bi bi-youtube" style={{ fontSize: '1.5rem' }}></i>
        </Button>
        <Button 
          variant="link" 
          className="text-white p-1"
          onClick={() => window.open('https://github.com/R-s0n', '_blank')}
          title="GitHub Profile"
        >
          <i className="bi bi-github" style={{ fontSize: '1.5rem' }}></i>
        </Button>
        <Button 
          variant="link" 
          className="text-white p-1"
          onClick={() => window.open('https://coff.ee/rs0n.evolv3', '_blank')}
          title="Buy Me a Coffee"
        >
          <i className="bi bi-cup-hot" style={{ fontSize: '1.5rem' }}></i>
        </Button>
        {canAdminOps && (
          <Button 
            variant="link" 
            className="text-white p-1"
            onClick={onImportClick}
            title="Import Database"
          >
            <i className="bi bi-upload" style={{ fontSize: '1.5rem' }}></i>
          </Button>
        )}
        {canAdminOps && (
          <Button 
            variant="link" 
            className="text-white p-1"
            onClick={onExportClick}
            title="Export Data"
          >
            <i className="bi bi-download" style={{ fontSize: '1.5rem' }}></i>
          </Button>
        )}
        <Button 
          variant="link" 
          className="text-white p-1"
          onClick={onToolsClick}
          title="Tools & Utilities"
        >
          <i className="bi bi-tools" style={{ fontSize: '1.5rem' }}></i>
        </Button>
        <Button
          variant="link"
          className={`p-1 ${isGlobalScanRunning ? 'text-danger' : 'text-white'}`}
          onClick={onGlobalScansClick}
          title="Global Scans"
        >
          <i className="bi bi-fire" style={{ fontSize: '1.5rem' }}></i>
        </Button>
        <Button
          variant="link"
          className="text-white p-1"
          onClick={onNotesClick}
          title="Notes"
        >
          <i className="bi bi-journal-text" style={{ fontSize: '1.5rem' }}></i>
        </Button>
        <Button
          variant="link"
          className="text-white p-1"
          onClick={onSettingsClick}
          title="Settings"
        >
          <i className="bi bi-gear" style={{ fontSize: '1.5rem' }}></i>
        </Button>
        {isAdmin && onTeamAdminClick && (
          <Button
            variant="link"
            className="text-white p-1"
            onClick={onTeamAdminClick}
            title="Team, Invites & Audit Log"
          >
            <i className="bi bi-people-fill" style={{ fontSize: '1.5rem' }}></i>
          </Button>
        )}
        {onAccountSecurityClick && (
          <Button
            variant="link"
            className="text-white p-1 d-inline-flex align-items-center gap-1 text-decoration-none"
            onClick={onAccountSecurityClick}
            title="Account Security, Passkeys & Extension Pairing"
          >
            <i className="bi bi-shield-lock" style={{ fontSize: '1.45rem' }}></i>
            {user && (
              <Badge bg={isAdmin ? 'danger' : 'secondary'} style={{ fontSize: '0.62rem' }}>
                {user.display_name || user.email}
              </Badge>
            )}
          </Button>
        )}
        {user && (
          <Button
            variant="link"
            className="text-secondary p-1"
            onClick={logout}
            title="Sign Out"
          >
            <i className="bi bi-box-arrow-right" style={{ fontSize: '1.45rem' }}></i>
          </Button>
        )}
      </Col>
    </Row>
  );
}

export default Ars0nFrameworkHeader;
