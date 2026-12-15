import React from 'react';
import { Modal, Button } from 'react-bootstrap';

function AppModal({
  show,
  onHide,
  title,
  subtitle = null,
  badge = null,
  size = 'lg',
  wide = false,
  fullscreen = false,
  className = '',
  dialogClassName = '',
  bodyClassName = '',
  headerActions = null,
  footer = null,
  footerLeft = null,
  footerRight = null,
  showDefaultClose = false,
  closeLabel = 'Close',
  children,
  ...rest
}) {
  const mergedDialogClass = [wide ? 'modal-90w' : '', dialogClassName]
    .filter(Boolean)
    .join(' ');

  const hasFooter = Boolean(footer || footerLeft || footerRight || showDefaultClose);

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
        <Modal.Header closeButton>
          <div className="d-flex align-items-center justify-content-between gap-3 w-100 min-w-0">
            <div className="min-w-0">
              <Modal.Title>
                <span>{title}</span>
                {badge}
              </Modal.Title>
              {subtitle && <div className="af-modal-subtitle mt-1">{subtitle}</div>}
            </div>
            {headerActions && (
              <div className="d-flex align-items-center gap-2 flex-shrink-0">
                {headerActions}
              </div>
            )}
          </div>
        </Modal.Header>
      )}
      <Modal.Body className={bodyClassName || undefined}>{children}</Modal.Body>
      {hasFooter && (
        <Modal.Footer className={footerLeft ? 'justify-content-between' : undefined}>
          {footer ? (
            footer
          ) : (
            <>
              <div className="d-flex align-items-center gap-2 flex-wrap">
                {footerLeft}
              </div>
              <div className="d-flex align-items-center gap-2 flex-wrap ms-auto">
                {footerRight}
                {showDefaultClose && (
                  <Button
                    variant="secondary"
                    className="af-btn-secondary"
                    onClick={onHide}
                  >
                    {closeLabel}
                  </Button>
                )}
              </div>
            </>
          )}
        </Modal.Footer>
      )}
    </Modal>
  );
}

export default AppModal;
