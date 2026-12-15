import React from 'react';
import { Modal } from 'react-bootstrap';

function AppModal({
  show,
  onHide,
  title,
  subtitle,
  size = 'lg',
  wide = false,
  fullscreen = false,
  className = '',
  dialogClassName = '',
  headerActions = null,
  footer = null,
  children,
  ...rest
}) {
  const mergedDialogClass = [wide ? 'modal-90w' : '', dialogClassName]
    .filter(Boolean)
    .join(' ');

  return (
    <Modal
      data-bs-theme="dark"
      show={show}
      onHide={onHide}
      size={fullscreen ? undefined : size}
      fullscreen={fullscreen}
      className={className}
      dialogClassName={mergedDialogClass || undefined}
      {...rest}
    >
      {title && (
        <Modal.Header closeButton className="bg-dark border-secondary">
          <div className="d-flex align-items-center justify-content-between w-100 pe-4">
            <div>
              <Modal.Title className="text-danger">{title}</Modal.Title>
              {subtitle && <div className="text-white-50 small mt-1">{subtitle}</div>}
            </div>
            {headerActions}
          </div>
        </Modal.Header>
      )}
      <Modal.Body className="bg-dark text-white">{children}</Modal.Body>
      {footer && <Modal.Footer className="bg-dark border-secondary">{footer}</Modal.Footer>}
    </Modal>
  );
}

export default AppModal;
