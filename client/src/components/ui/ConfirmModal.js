import React, { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState } from 'react';
import AppModal from './AppModal';
import Button from './Button';

const ConfirmContext = createContext(null);

let imperativeConfirm = null;

function resolveTone(tone, variant) {
  if (tone === 'primary' || tone === 'danger') return tone;
  if (variant && variant !== 'danger') return 'primary';
  return 'danger';
}

/**
 * Imperative confirmation bridge returning Promise<boolean> (BUILD-SPEC 3.7.2).
 * Renders through AppModal size="sm" with [Confirm] [Cancel] order and initial focus on Cancel.
 */
export function confirmDialog(input) {
  const options =
    typeof input === 'string'
      ? { body: input }
      : (input || {});
  if (imperativeConfirm) {
    return imperativeConfirm(options);
  }
  if (typeof window !== 'undefined' && typeof window.confirm === 'function') {
    return Promise.resolve(window.confirm(options.body || options.message || 'Confirm this action?'));
  }
  return Promise.resolve(false);
}

export function ConfirmProvider({ children }) {
  const [request, setRequest] = useState(null);
  const resolverRef = useRef(null);
  const cancelBtnRef = useRef(null);

  const settle = useCallback((result) => {
    const fn = resolverRef.current;
    resolverRef.current = null;
    setRequest(null);
    if (fn) fn(Boolean(result));
  }, []);

  const ask = useCallback((input) => {
    const opts = typeof input === 'string' ? { body: input } : (input || {});
    return new Promise((resolve) => {
      if (resolverRef.current) {
        resolverRef.current(false);
      }
      resolverRef.current = resolve;
      setRequest({
        title: opts.title || 'Confirm this action?',
        body: opts.body !== undefined ? opts.body : (opts.message || 'Are you sure you want to continue?'),
        facts: Array.isArray(opts.facts) ? opts.facts : null,
        confirmLabel: opts.confirmLabel || 'Confirm',
        cancelLabel: opts.cancelLabel || 'Cancel',
        tone: resolveTone(opts.tone, opts.variant),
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
  const confirmTier = request?.tone || 'primary';

  return (
    <ConfirmContext.Provider value={value}>
      {children}
      <AppModal
        show={Boolean(request)}
        onHide={() => settle(false)}
        size="sm"
        title={request?.title || 'Confirm this action?'}
        initialFocus={cancelBtnRef}
        centered
        footerActions={
          <>
            <Button
              tier={confirmTier}
              size="lg"
              onClick={() => settle(true)}
            >
              {request?.confirmLabel || 'Confirm'}
            </Button>
            <Button
              ref={cancelBtnRef}
              tier="link"
              size="lg"
              onClick={() => settle(false)}
            >
              {request?.cancelLabel || 'Cancel'}
            </Button>
          </>
        }
      >
        <div className="af-confirm-body">
          {request?.body}
        </div>
        {request?.facts && request.facts.length > 0 && (
          <dl className="af-facts af-confirm-facts">
            {request.facts.map((fact, idx) => (
              <React.Fragment key={fact.label || idx}>
                <dt>{fact.label}</dt>
                <dd>{fact.value}</dd>
              </React.Fragment>
            ))}
          </dl>
        )}
      </AppModal>
    </ConfirmContext.Provider>
  );
}

export function useConfirm() {
  const ctx = useContext(ConfirmContext);
  if (ctx) return ctx.confirm;
  return confirmDialog;
}

export default ConfirmProvider;
