import React, { useCallback, useEffect, useId, useRef } from 'react';
import { Modal } from 'react-bootstrap';
import Button from './Button';
import useUnsavedGuard from './useUnsavedGuard';
import { markResultsModalOpened } from '../../workspace/docs/docsClient';

const VALID_SIZES = new Set(['sm', 'md', 'lg', 'xl', 'full']);

function resolveModalSize(size, wide, fullscreen) {
  if (fullscreen) return 'full';
  if (wide) return 'xl';
  if (VALID_SIZES.has(size)) return size;
  return 'lg';
}

function resolveModalKind(size) {
  if (size === 'sm' || size === 'md') return 'dialog';
  if (size === 'full') return 'workspace';
  return 'sheet';
}

/**
 * Single modal shell for every dialog, sheet, and full workspace (BUILD-SPEC 3.6).
 * This is the only file in client/src that imports Modal from react-bootstrap.
 */
function AppModal({
  show = false,
  onHide,
  size = 'lg',
  title = null,
  lead = null,
  status = null,
  headerActions = null,
  tabs = null,
  tools = null,
  footerActions = null,
  footerMeta = null,
  closeInFooter = false,
  dirty = false,
  onSaveFromGuard = null,
  onDiscardFromGuard = null,
  guardDescription = onSaveFromGuard
    ? "Your changes haven't been saved."
    : 'It is not saved, and closing this window removes it.',
  guardBlockedReason = null,
  bodyFlush = false,
  initialFocus = 'title',
  className = '',
  closeLabel = 'Close',
  // Back-compat deprecated props mapped cleanly until every modal finishes Phase 4
  subtitle = null,
  badge = null,
  wide = false,
  fullscreen = false,
  dialogClassName = '',
  bodyClassName = '',
  footer = null,
  footerLeft = null,
  footerRight = null,
  showDefaultClose = false,
  children,
  // Strip retired static backdrop / keyboard=false / surface props (3.6.4)
  backdrop: _ignoredBackdrop,
  keyboard: _ignoredKeyboard,
  surface: _ignoredSurface,
  ...rest
}) {
  const titleId = useId();
  const leadId = useId();
  const titleRef = useRef(null);

  const resolvedSize = resolveModalSize(size, wide, fullscreen);
  const kind = resolveModalKind(resolvedSize);
  const resolvedLead = lead ?? subtitle;
  const resolvedCloseInFooter = Boolean(closeInFooter || showDefaultClose);
  const resolvedFooterActions = footerActions ?? footerLeft;
  const resolvedFooterMeta = footerMeta ?? footerRight;

  useEffect(() => {
    if (!show || typeof title !== 'string') return;
    if (/(results|live web servers|attack surface|subdomains|endpoints|findings|metadata|roi|pointers)/i.test(title)) {
      markResultsModalOpened();
    }
  }, [show, title]);

  const titleText = typeof title === 'string' ? title : 'this view';
  const guard = useUnsavedGuard({
    dirty: Boolean(show && dirty),
    onSave: onSaveFromGuard,
    onDiscard: onDiscardFromGuard,
    onLeave: onHide,
    title: onSaveFromGuard ? `Save your changes to ${titleText}?` : 'Discard what you typed?',
    discardLabel: onSaveFromGuard ? 'Discard changes' : 'Discard',
    description: guardDescription,
    blockedReason: guardBlockedReason,
  });

  const requestClose = useCallback(() => {
    if (guard.open) {
      // Escape while the unsaved guard is open means Keep editing (3.8)
      guard.cancel();
      return;
    }
    if (dirty) {
      guard.request(() => onHide?.());
      return;
    }
    onHide?.();
  }, [guard, dirty, onHide]);

  const applyInitialFocus = useCallback(() => {
    if (initialFocus && typeof initialFocus === 'object' && initialFocus.current) {
      initialFocus.current.focus?.();
      return;
    }
    if (initialFocus === 'title' && titleRef.current) {
      titleRef.current.focus?.();
    }
  }, [initialFocus]);

  useEffect(() => {
    if (!show) return undefined;
    const raf = requestAnimationFrame(applyInitialFocus);
    return () => cancelAnimationFrame(raf);
  }, [show, applyInitialFocus]);

  const hasStandardFooter = Boolean(
    resolvedFooterActions || resolvedFooterMeta || resolvedCloseInFooter
  );
  const showFooter = Boolean(guard.open || footer || hasStandardFooter);

  const mergedDialogClass = [
    'af-modal',
    `af-modal-${resolvedSize}`,
    dialogClassName,
  ]
    .filter(Boolean)
    .join(' ');

  const mergedContentClass = [
    'af-modal-content',
    `is-${kind}`,
  ].join(' ');

  return (
    <Modal
      data-bs-theme="dark"
      show={Boolean(show)}
      onHide={requestClose}
      onEntered={applyInitialFocus}
      restoreFocus
      aria-labelledby={title ? titleId : undefined}
      aria-describedby={resolvedLead ? leadId : undefined}
      className={className}
      dialogClassName={mergedDialogClass}
      contentClassName={mergedContentClass}
      {...rest}
    >
      <div className="af-modal-head">
        <div className="af-modal-head-copy">
          {title && (
            <h2 ref={titleRef} id={titleId} tabIndex={-1} className="af-modal-title">
              <span>{title}</span>
              {badge}
            </h2>
          )}
          {resolvedLead && (
            <div id={leadId} className="af-modal-lead">
              {resolvedLead}
            </div>
          )}
        </div>

        <div className="af-modal-head-right">
          {status}
          {headerActions && <div className="af-modal-head-actions">{headerActions}</div>}
          <Button
            tier="ghost"
            icon="bi-x-lg"
            className="af-modal-close"
            aria-label="Close"
            title="Close"
            onClick={requestClose}
          />
        </div>
      </div>

      {tabs && <div className="af-modal-tabs">{tabs}</div>}
      {tools && <div className="af-modal-tools">{tools}</div>}

      <div
        className={`af-modal-body${bodyFlush ? ' is-flush' : ''}${bodyClassName ? ` ${bodyClassName}` : ''}`}
      >
        {children}
      </div>

      {showFooter && (
        <div className="af-modal-foot">
          {guard.open ? (
            guard.node
          ) : footer ? (
            footer
          ) : (
            <>
              <div className="af-modal-foot-actions">
                {typeof resolvedFooterActions === 'function'
                  ? resolvedFooterActions({ requestClose })
                  : resolvedFooterActions}
                {resolvedCloseInFooter && !resolvedFooterActions && (
                  <Button tier="secondary" size="lg" onClick={requestClose}>
                    {closeLabel}
                  </Button>
                )}
                {resolvedCloseInFooter && resolvedFooterActions && (
                  <Button tier="secondary" size="lg" onClick={requestClose}>
                    {closeLabel}
                  </Button>
                )}
              </div>
              {resolvedFooterMeta && (
                <div className="af-modal-meta">{resolvedFooterMeta}</div>
              )}
            </>
          )}
        </div>
      )}
    </Modal>
  );
}

export default AppModal;
