import React, { createContext, useCallback, useContext, useEffect, useId, useMemo, useRef, useState } from 'react';
import { Modal, Button } from 'react-bootstrap';

const ConfirmContext = createContext(null);

let imperativeConfirm = null;

/**
 * Imperative confirmation bridge returning Promise<boolean>.
 * Uses the mounted dark-theme ConfirmProvider modal in the app, and gracefully falls back
 * when invoked in isolated unit tests without a ConfirmProvider wrapper.
 */
export function confirmDialog(input) {
  const options =
    typeof input === 'string'
      ? { message: input }
      : (input || {});
  if (imperativeConfirm) {
    return imperativeConfirm(options);
  }
  if (typeof window !== 'undefined' && typeof window.confirm === 'function') {
    return Promise.resolve(window.confirm(options.message || 'Confirm this action?'));
  }
  return Promise.resolve(false);
}

export function ConfirmProvider({ children }) {
  const [request, setRequest] = useState(null);
  const resolverRef = useRef(null);
  const titleId = useId();

  const settle = useCallback((result) => {
    const fn = resolverRef.current;
    resolverRef.current = null;
    setRequest(null);
    if (fn) fn(Boolean(result));
  }, []);

  const ask = useCallback((input) => {
    const opts = typeof input === 'string' ? { message: input } : (input || {});
    return new Promise((resolve) => {
      if (resolverRef.current) {
        resolverRef.current(false);
      }
      resolverRef.current = resolve;
      setRequest({
        title: opts.title || 'Confirm Action',
        message: opts.message || 'Are you sure you want to continue?',
        confirmLabel: opts.confirmLabel || 'Confirm',
        cancelLabel: opts.cancelLabel || 'Cancel',
        variant: opts.variant || 'danger',
      });
    });
  }, []);

  useEffect(() => {
    imperativeConfirm = ask;
    return () => {
      if (imperativeConfirm === ask) {
        imperativeConfirm = null;
      }
    };
  }, [ask]);

  const value = useMemo(() => ({ confirm: ask }), [ask]);
  const isDestructive = (request?.variant || 'danger') === 'danger';

  return (
    <ConfirmContext.Provider value={value}>
      {children}
      <Modal
        data-bs-theme="dark"
        show={Boolean(request)}
        onHide={() => settle(false)}
        centered
        aria-labelledby={titleId}
      >
        <Modal.Header closeButton>
          <Modal.Title id={titleId} className="fs-5">
            {request?.title || 'Confirm Action'}
          </Modal.Title>
        </Modal.Header>
        <Modal.Body style={{ whiteSpace: 'pre-line' }}>
          {request?.message}
        </Modal.Body>
        <Modal.Footer>
          {/* Place initial focus on the safe Cancel action per accessible dialog guidance */}
          <Button
            variant="secondary"
            className="af-btn-secondary"
            autoFocus
            onClick={() => settle(false)}
          >
            {request?.cancelLabel || 'Cancel'}
          </Button>
          <Button
            variant={request?.variant || 'danger'}
            className={isDestructive ? 'af-btn-danger-solid' : 'af-btn-primary'}
            onClick={() => settle(true)}
          >
            {request?.confirmLabel || 'Confirm'}
          </Button>
        </Modal.Footer>
      </Modal>
    </ConfirmContext.Provider>
  );
}

export function useConfirm() {
  const ctx = useContext(ConfirmContext);
  if (ctx) return ctx.confirm;
  return confirmDialog;
}

export default ConfirmProvider;
