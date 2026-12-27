import React, { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState } from 'react';

const ToastContext = createContext(null);

let imperativePushToast = null;
let imperativeDismissToast = null;

/**
 * Imperative toast bridge for non-React utilities (e.g. scan initiators) or components
 * outside a ToastProvider subtree.
 */
export function showToast(input, variant = 'danger', options = {}) {
  const payload =
    typeof input === 'string'
      ? { message: input, variant, ...options }
      : { variant: 'info', ...input };
  if (imperativePushToast) {
    return imperativePushToast(payload);
  }
  if (typeof console !== 'undefined' && console.warn) {
    console.warn('[Toast]', payload.variant, payload.message);
  }
  return null;
}

export function dismissToast(id) {
  if (imperativeDismissToast) {
    imperativeDismissToast(id);
  }
}

function announceToastText(text) {
  if (!text) return;
  try {
    if (typeof document !== 'undefined' && typeof document.ariaNotify === 'function') {
      document.ariaNotify(text, { priority: 'normal' });
    }
  } catch {
    // Fallback ARIA live region remains active below.
  }
}

function ToastItem({ toast, onDismiss }) {
  const pausedRef = useRef(false);
  const timerRef = useRef(null);
  const defaultDuration = toast.variant === 'danger' ? 0 : 4000;
  const duration = toast.duration ?? defaultDuration;

  const schedule = useCallback(() => {
    if (duration <= 0) return;
    clearTimeout(timerRef.current);
    timerRef.current = setTimeout(() => {
      if (!pausedRef.current) {
        onDismiss(toast.id);
      }
    }, duration);
  }, [duration, onDismiss, toast.id]);

  useEffect(() => {
    schedule();
    return () => clearTimeout(timerRef.current);
  }, [schedule, toast.updatedAt]);

  const pause = () => {
    pausedRef.current = true;
    clearTimeout(timerRef.current);
  };

  const resume = () => {
    pausedRef.current = false;
    schedule();
  };

  const iconByVariant = {
    danger: 'bi-exclamation-triangle-fill',
    success: 'bi-check-circle-fill',
    warning: 'bi-exclamation-circle-fill',
    info: 'bi-info-circle-fill',
  };
  const icon = iconByVariant[toast.variant] || iconByVariant.info;

  return (
    <div
      className={`af-toast-card af-toast-${toast.variant || 'info'}`}
      onMouseEnter={pause}
      onMouseLeave={resume}
      onFocus={pause}
      onBlur={resume}
    >
      <i className={`bi ${icon} mt-1`} aria-hidden="true" />
      <div className="flex-grow-1">
        {toast.title && <div className="fw-bold mb-1">{toast.title}</div>}
        <div style={{ whiteSpace: 'pre-wrap' }}>{toast.message}</div>
        {toast.action && toast.action.label && (
          <div className="mt-1">
            <button
              type="button"
              className="af-ui-btn af-ui-btn--link af-ui-btn--sm"
              onClick={() => {
                toast.action.onClick?.();
                onDismiss(toast.id);
              }}
            >
              {toast.action.label}
            </button>
          </div>
        )}
      </div>
      <button
        type="button"
        className="af-toast-close"
        aria-label="Dismiss notification"
        onClick={() => onDismiss(toast.id)}
      >
        <i className="bi bi-x-lg" aria-hidden="true" />
      </button>
    </div>
  );
}

export function ToastProvider({ children }) {
  const [toasts, setToasts] = useState([]);
  const [liveAnnouncement, setLiveAnnouncement] = useState('');
  const nextId = useRef(1);

  const dismiss = useCallback((id) => {
    setToasts((prev) => prev.filter((t) => t.id !== id));
  }, []);

  const pushToast = useCallback((input, variant = 'info', options = {}) => {
    const payload =
      typeof input === 'string'
        ? { message: input, variant, ...options }
        : { variant: 'info', ...input };
    const id = payload.id != null ? payload.id : nextId.current++;
    const item = {
      id,
      title: payload.title || '',
      message: String(payload.message || ''),
      variant: payload.variant || 'info',
      duration: payload.duration,
      action: payload.action || null,
      silent: Boolean(payload.silent),
      updatedAt: Date.now(),
    };
    setToasts((prev) => {
      const existingIdx = prev.findIndex((t) => t.id === id);
      if (existingIdx >= 0) {
        const next = [...prev];
        next[existingIdx] = item;
        return next;
      }
      return [...prev.slice(-4), item];
    });
    if (!item.silent) {
      const text = item.title ? `${item.title}: ${item.message}` : item.message;
      announceToastText(text);
      setLiveAnnouncement(text);
    }
    return id;
  }, []);

  useEffect(() => {
    imperativePushToast = pushToast;
    imperativeDismissToast = dismiss;
    return () => {
      if (imperativePushToast === pushToast) imperativePushToast = null;
      if (imperativeDismissToast === dismiss) imperativeDismissToast = null;
    };
  }, [pushToast, dismiss]);

  const value = useMemo(
    () => ({
      toast: pushToast,
      dismissToast: dismiss,
      success: (msg, opts) => pushToast(msg, 'success', opts),
      error: (msg, opts) => pushToast(msg, 'danger', opts),
      warning: (msg, opts) => pushToast(msg, 'warning', opts),
      info: (msg, opts) => pushToast(msg, 'info', opts),
    }),
    [pushToast, dismiss]
  );

  return (
    <ToastContext.Provider value={value}>
      {children}
      <div className="visually-hidden" aria-live="polite" aria-atomic="true">
        {liveAnnouncement}
      </div>
      <div role="region" aria-label="Notifications" className="af-toast-region">
        {toasts.map((t) => (
          <ToastItem key={t.id} toast={t} onDismiss={dismiss} />
        ))}
      </div>
    </ToastContext.Provider>
  );
}

export function useToast() {
  const ctx = useContext(ToastContext);
  if (ctx) return ctx;
  return {
    toast: showToast,
    dismissToast,
    success: (msg, opts) => showToast(msg, 'success', opts),
    error: (msg, opts) => showToast(msg, 'danger', opts),
    warning: (msg, opts) => showToast(msg, 'warning', opts),
    info: (msg, opts) => showToast(msg, 'info', opts),
  };
}

export default ToastProvider;
