import React, { useCallback, useEffect, useId, useRef, useState } from 'react';
import Button from './Button';
import Callout from './Callout';

// Everything on the page that holds typed work, the newest last. Leaving the page asks that one.
const unsaved = [];

/**
 * Asks before a page change throws typed work away. `next` leaves the page. `stay` runs when the
 * person keeps editing, or has gone back to the page they were on.
 */
export function askBeforeLeaving(next, stay) {
  const newest = unsaved[unsaved.length - 1];
  if (newest) newest.current(next, stay);
  else next();
}

function warnBeforeUnload(event) {
  event.preventDefault();
  event.returnValue = '';
}

/**
 * Dirty-close / dirty-switch unsaved changes guard (BUILD-SPEC 3.8).
 * Replaces modal footers, MasterDetail heads, or workspace headers while open.
 */
export function useUnsavedGuard({
  dirty = false,
  onSave = null,
  onDiscard = null,
  description = "Your changes haven't been saved.",
  title = 'Save your changes?',
  saveLabel = 'Save and close',
  discardLabel = 'Discard changes',
  keepLabel = 'Keep editing',
  blockedReason = null,
  // Runs first when typed work is given up or saved because the person goes to another page.
  onLeave = null,
} = {}) {
  const [open, setOpen] = useState(false);
  const [saving, setSaving] = useState(false);
  const [saveError, setSaveError] = useState(null);
  const pendingNextRef = useRef(null);
  const stayRef = useRef(null);
  const headingRef = useRef(null);
  const titleId = useId();

  useEffect(() => {
    if (!dirty && open) {
      setOpen(false);
      setSaveError(null);
      pendingNextRef.current = null;
      const stay = stayRef.current;
      stayRef.current = null;
      stay?.();
    }
  }, [dirty, open]);

  useEffect(() => {
    if (open && headingRef.current && typeof headingRef.current.focus === 'function') {
      headingRef.current.focus();
    }
  }, [open]);

  const request = useCallback(
    (next) => {
      if (!dirty) {
        next?.();
        return;
      }
      pendingNextRef.current = next || null;
      stayRef.current = null;
      setSaveError(null);
      setOpen(true);
    },
    [dirty]
  );

  const leaveRef = useRef(null);
  leaveRef.current = (next, stay) => {
    request(() => {
      onLeave?.();
      next();
    });
    stayRef.current = stay || null;
  };

  useEffect(() => {
    if (!dirty) return undefined;
    unsaved.push(leaveRef);
    window.addEventListener('beforeunload', warnBeforeUnload);
    return () => {
      unsaved.splice(unsaved.indexOf(leaveRef), 1);
      if (unsaved.length === 0) window.removeEventListener('beforeunload', warnBeforeUnload);
    };
  }, [dirty]);

  const cancel = useCallback(() => {
    if (saving) return;
    const stay = stayRef.current;
    setOpen(false);
    setSaveError(null);
    pendingNextRef.current = null;
    stayRef.current = null;
    stay?.();
  }, [saving]);

  const discard = useCallback(() => {
    if (saving) return;
    const next = pendingNextRef.current;
    pendingNextRef.current = null;
    stayRef.current = null;
    setOpen(false);
    setSaveError(null);
    onDiscard?.();
    next?.();
  }, [saving, onDiscard]);

  const save = useCallback(async () => {
    if (saving || blockedReason || !onSave) return;
    setSaving(true);
    setSaveError(null);
    // A save makes the form clean, and that forgets the next step before this function goes on.
    const next = pendingNextRef.current;
    const stay = stayRef.current;
    stayRef.current = null;
    let done = false;
    try {
      const ok = await onSave();
      if (ok !== false) {
        done = true;
        pendingNextRef.current = null;
        setOpen(false);
        next?.();
      }
    } catch (err) {
      setSaveError(err?.message || 'Could not save changes.');
    } finally {
      if (!done) stayRef.current = stay;
      setSaving(false);
    }
  }, [saving, blockedReason, onSave]);

  const handleKeyDown = (event) => {
    if (event.key === 'Escape') {
      event.preventDefault();
      event.stopPropagation();
      cancel();
    }
  };

  const node = open ? (
    <div
      className="af-unsaved-guard"
      role="region"
      aria-labelledby={titleId}
      onKeyDown={handleKeyDown}
    >
      <div className="af-unsaved-guard-copy">
        <h3 ref={headingRef} id={titleId} tabIndex={-1} className="af-unsaved-guard-title">
          {title}
        </h3>
        {description && <p className="af-unsaved-guard-desc">{description}</p>}
        {saveError && (
          <Callout tone="danger" compact>
            {saveError}
          </Callout>
        )}
      </div>
      <div className="af-unsaved-guard-actions">
        {blockedReason ? (
          <span className="af-unsaved-guard-blocked">{blockedReason}</span>
        ) : (
          onSave && (
            <Button
              tier="primary"
              size="md"
              busy={saving}
              busyLabel="Saving…"
              onClick={save}
            >
              {saveLabel}
            </Button>
          )
        )}
        <Button tier="secondary" size="md" disabled={saving} onClick={discard}>
          {discardLabel}
        </Button>
        <Button tier="link" size="md" disabled={saving} onClick={cancel}>
          {keepLabel}
        </Button>
      </div>
    </div>
  ) : null;

  return {
    open,
    saving,
    saveError,
    request,
    cancel,
    discard,
    save,
    node,
  };
}

export default useUnsavedGuard;
