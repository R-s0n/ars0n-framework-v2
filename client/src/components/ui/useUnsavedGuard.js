import React, { useCallback, useEffect, useId, useRef, useState } from 'react';
import Button from './Button';
import Callout from './Callout';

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
} = {}) {
  const [open, setOpen] = useState(false);
  const [saving, setSaving] = useState(false);
  const [saveError, setSaveError] = useState(null);
  const pendingNextRef = useRef(null);
  const headingRef = useRef(null);
  const titleId = useId();

  useEffect(() => {
    if (!dirty && open) {
      setOpen(false);
      setSaveError(null);
      pendingNextRef.current = null;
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
      setSaveError(null);
      setOpen(true);
    },
    [dirty]
  );

  const cancel = useCallback(() => {
    if (saving) return;
    setOpen(false);
    setSaveError(null);
    pendingNextRef.current = null;
  }, [saving]);

  const discard = useCallback(() => {
    if (saving) return;
    const next = pendingNextRef.current;
    pendingNextRef.current = null;
    setOpen(false);
    setSaveError(null);
    onDiscard?.();
    next?.();
  }, [saving, onDiscard]);

  const save = useCallback(async () => {
    if (saving || blockedReason || !onSave) return;
    setSaving(true);
    setSaveError(null);
    try {
      const ok = await onSave();
      if (ok !== false) {
        const next = pendingNextRef.current;
        pendingNextRef.current = null;
        setOpen(false);
        next?.();
      }
    } catch (err) {
      setSaveError(err?.message || 'Could not save changes.');
    } finally {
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
              busyLabel="Saving\u2026"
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
