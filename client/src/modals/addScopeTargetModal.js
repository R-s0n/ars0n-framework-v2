import { Modal, Button, Form, Card, Row, Col } from 'react-bootstrap';
import { useEffect } from 'react';

function AddScopeTargetModal({
  show,
  handleClose,
  selections,
  handleSelect,
  handleFormSubmit,
  errorMessage,
  showBackButton,
  onBackClick,
}) {
  useEffect(() => {
    if (show) {
      const scrollbarWidth = window.innerWidth - document.documentElement.clientWidth;
      document.body.style.paddingRight = `${scrollbarWidth}px`;
    } else {
      document.body.style.paddingRight = '';
    }
    return () => {
      document.body.style.paddingRight = '';
    };
  }, [show]);

  const getPlaceholder = () => {
    switch (selections.type) {
      case 'Company':
        return 'Example: Google';
      case 'Wildcard':
        return 'Example: *.google.com';
      case 'URL':
        return 'Example: https://app.example.com';
      default:
        return 'Choose your scope target...';
    }
  };

  const handleSubmit = () => {
    if (handleFormSubmit && typeof handleFormSubmit === 'function') {
      handleFormSubmit();
    }
  };

  const targetTypes = [
    {
      type: 'Company',
      description: 'Any asset owned by an organization',
      disabled: false,
    },
    {
      type: 'Wildcard',
      description: 'Any subdomain under the root domain',
      disabled: false,
    },
    {
      type: 'URL',
      description: 'Any attack vector targeting a single domain',
      disabled: false,
    },
  ];

  return (
    <Modal
      show={show}
      onHide={handleClose}
      backdrop="static"
      keyboard={false}
      animation={true}
      size="md"
      centered
      data-bs-theme="dark"
    >
      <Modal.Header closeButton>
        <div className="d-flex align-items-center gap-3">
          <img
            src="/images/logo.avif"
            alt="Ars0n Framework"
            style={{ width: '36px', height: '36px', objectFit: 'contain' }}
          />
          <div>
            <Modal.Title className="fs-5 mb-0">Add Scope Target</Modal.Title>
            <div className="af-modal-subtitle">Select a workflow type and enter your scope</div>
          </div>
        </div>
      </Modal.Header>
      <Modal.Body>
        {errorMessage && (
          <div className="alert alert-danger py-2 small mb-3" role="alert">
            {errorMessage}
          </div>
        )}
        <Row className="g-2 mb-3">
          {targetTypes.map((target) => {
            const isSelected = selections.type === target.type;
            return (
              <Col xs={12} key={target.type}>
                <Card
                  onClick={() => !target.disabled && handleSelect('type', target.type)}
                  style={{
                    cursor: target.disabled ? 'not-allowed' : 'pointer',
                    opacity: target.disabled ? 0.5 : 1,
                    backgroundColor: isSelected ? 'var(--af-target-card-bg)' : 'var(--af-surface-canvas)',
                    borderColor: isSelected ? 'rgba(255, 92, 92, 0.55)' : 'var(--af-border-hairline)',
                  }}
                >
                  <Card.Body className="d-flex align-items-center py-2 px-3">
                    <img
                      src={`/images/${target.type}.png`}
                      alt={target.type}
                      style={{ width: '38px', height: '38px', marginRight: '14px' }}
                    />
                    <div>
                      <div className="fw-semibold">{target.type}</div>
                      <div className="small" style={{ color: 'var(--af-text-secondary)' }}>
                        {target.description}
                      </div>
                    </div>
                  </Card.Body>
                </Card>
              </Col>
            );
          })}
        </Row>
        <Form.Group className="mb-3" controlId="scopeTargetInput">
          <Form.Label className="small fw-medium mb-1">Scope Target</Form.Label>
          <Form.Control
            type="text"
            className="custom-input"
            placeholder={getPlaceholder()}
            value={selections.inputText}
            onChange={(e) => handleSelect('inputText', e.target.value)}
            onKeyDown={(event) => {
              if (event.key === 'Enter') {
                event.preventDefault();
                handleFormSubmit();
              }
            }}
          />
        </Form.Group>
        <Form.Group controlId="scopeTargetVisibility">
          <Form.Label className="small fw-medium mb-1">Collaboration Visibility</Form.Label>
          <Form.Select
            size="sm"
            value={selections.visibility || 'workspace'}
            onChange={(e) => handleSelect('visibility', e.target.value)}
          >
            <option value="workspace">Workspace (shared with all authenticated teammates)</option>
            <option value="restricted">Restricted (only you, invited collaborators, and admins)</option>
          </Form.Select>
        </Form.Group>
      </Modal.Body>
      <Modal.Footer className="justify-content-between">
        <div>
          {showBackButton && (
            <Button variant="secondary" className="af-btn-secondary" onClick={onBackClick}>
              <i className="bi bi-arrow-left me-1" aria-hidden="true" />
              Back
            </Button>
          )}
        </div>
        <div className="d-flex gap-2 ms-auto">
          <Button variant="secondary" className="af-btn-secondary" onClick={handleClose}>
            Cancel
          </Button>
          <Button variant="light" className="af-btn-primary" onClick={handleSubmit}>
            Add Scope Target
          </Button>
        </div>
      </Modal.Footer>
    </Modal>
  );
}

export default AddScopeTargetModal;
