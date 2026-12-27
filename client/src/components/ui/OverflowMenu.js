import React, { useCallback, useEffect, useId, useLayoutEffect, useMemo, useRef, useState } from 'react';
import Button from './Button';

function normalizeMenuItems(rawItems) {
  const valid = (rawItems || []).filter(Boolean);
  const hasGrouped = valid.some((item) => Boolean(item.group));
  if (!hasGrouped) return valid;

  const folded = [];
  const views = [];
  const manage = [];
  const fixed = [];
  const ungrouped = [];

  for (const item of valid) {
    if (item.group === 'folded') folded.push(item);
    else if (item.group === 'views') views.push(item);
    else if (item.group === 'manage' || item.group === 'settings') manage.push(item);
    else if (item.group === 'fixed') fixed.push(item);
    else ungrouped.push(item);
  }

  const out = [];
  const pushSep = () => {
    if (out.length > 0 && out[out.length - 1]?.type !== 'separator') {
      out.push({ type: 'separator' });
    }
  };

  if (folded.length > 0) {
    out.push(...folded);
  }

  const showGroupCaptions = views.length > 0 && manage.length > 0;

  if (views.length > 0) {
    pushSep();
    if (showGroupCaptions) out.push({ type: 'caption', label: 'Views' });
    out.push(...views);
  }

  if (manage.length > 0) {
    pushSep();
    if (showGroupCaptions) out.push({ type: 'caption', label: 'Manage' });
    out.push(...manage);
  }

  if (ungrouped.length > 0) {
    pushSep();
    out.push(...ungrouped);
  }

  if (fixed.length > 0) {
    pushSep();
    out.push(...fixed);
  }

  return out;
}

/**
 * Disclosure menu for overflow actions (cards, table rows, toolbar account menu).
 * Supports fixed group ordering (folded -> views -> manage -> fixed, BUILD-SPEC 2.8.2),
 * disabledReason second line, keyboard navigation (ArrowUp/ArrowDown/Home/End/Escape/Tab),
 * viewport flip, click-outside dismissal, and focus restoration to the trigger button.
 */
export default function OverflowMenu({
  items = [],
  label = 'More actions',
  align = 'right',
  itemHeight = 'compact',
  minWidth = 220,
  size = 'md',
  renderTrigger = null,
  onOpenChange = null,
  className = '',
  ...rest
}) {
  const [open, setOpen] = useState(false);
  const [flipAbove, setFlipAbove] = useState(false);
  const rootRef = useRef(null);
  const triggerRef = useRef(null);
  const menuRef = useRef(null);
  const focusOnOpenRef = useRef(null); // 'first' | 'last' | null
  const menuId = useId();

  const visibleItems = useMemo(() => normalizeMenuItems(items), [items]);

  const setMenuOpen = useCallback(
    (next, { focus = null, restoreFocus = false } = {}) => {
      focusOnOpenRef.current = focus;
      setOpen(next);
      onOpenChange?.(next);
      if (!next) {
        setFlipAbove(false);
        if (restoreFocus) {
          requestAnimationFrame(() => {
            triggerRef.current?.focus?.();
          });
        }
      }
    },
    [onOpenChange]
  );

  const getEnabledItems = useCallback(() => {
    if (!menuRef.current) return [];
    return Array.from(
      menuRef.current.querySelectorAll('[role="menuitem"], [role="menuitemcheckbox"], [role="menuitemradio"]')
    ).filter((el) => !el.disabled && el.getAttribute('aria-disabled') !== 'true');
  }, []);

  useEffect(() => {
    if (!open) return;
    const focusMode = focusOnOpenRef.current;
    if (focusMode) {
      focusOnOpenRef.current = null;
      requestAnimationFrame(() => {
        const list = getEnabledItems();
        if (focusMode === 'last') {
          list[list.length - 1]?.focus?.();
        } else {
          list[0]?.focus?.();
        }
      });
    }
  }, [open, getEnabledItems]);

  useLayoutEffect(() => {
    if (!open || !menuRef.current || typeof window === 'undefined') return;
    const rect = menuRef.current.getBoundingClientRect();
    // The window ends where the strip with the messages starts.
    const noticeHeight = parseFloat(document.documentElement.style.getPropertyValue('--notice-h')) || 0;
    if (rect.height > 0 && rect.bottom > window.innerHeight - noticeHeight - 8) {
      setFlipAbove(true);
    }
  }, [open]);

  useEffect(() => {
    if (!open) return;
    const handlePointerDown = (e) => {
      if (rootRef.current && !rootRef.current.contains(e.target)) {
        setMenuOpen(false);
      }
    };
    const handleKeyDown = (e) => {
      if (e.key === 'Escape') {
        e.preventDefault();
        e.stopPropagation();
        setMenuOpen(false, { restoreFocus: true });
      }
    };
    document.addEventListener('pointerdown', handlePointerDown);
    document.addEventListener('mousedown', handlePointerDown);
    // In the capture phase, because a window around it closes on an Escape that reaches the page.
    document.addEventListener('keydown', handleKeyDown, true);
    return () => {
      document.removeEventListener('pointerdown', handlePointerDown);
      document.removeEventListener('mousedown', handlePointerDown);
      document.removeEventListener('keydown', handleKeyDown, true);
    };
  }, [open, setMenuOpen]);

  const handleTriggerKeyDown = (e) => {
    if (e.key === 'ArrowDown' || e.key === 'Enter' || e.key === ' ') {
      e.preventDefault();
      if (!open) {
        setMenuOpen(true, { focus: 'first' });
      } else {
        const list = getEnabledItems();
        list[0]?.focus?.();
      }
    } else if (e.key === 'ArrowUp') {
      e.preventDefault();
      if (!open) {
        setMenuOpen(true, { focus: 'last' });
      } else {
        const list = getEnabledItems();
        list[list.length - 1]?.focus?.();
      }
    }
  };

  const handleMenuKeyDown = (e) => {
    if (e.key === 'Tab') {
      setMenuOpen(false);
      return;
    }
    if (!['ArrowDown', 'ArrowUp', 'Home', 'End'].includes(e.key)) return;
    const list = getEnabledItems();
    if (!list.length) return;
    e.preventDefault();
    const idx = list.indexOf(document.activeElement);
    let nextIdx = 0;
    if (e.key === 'Home') nextIdx = 0;
    else if (e.key === 'End') nextIdx = list.length - 1;
    else if (e.key === 'ArrowDown') nextIdx = idx < 0 ? 0 : (idx + 1) % list.length;
    else if (e.key === 'ArrowUp') nextIdx = idx <= 0 ? list.length - 1 : idx - 1;
    list[nextIdx]?.focus?.();
  };

  const triggerProps = {
    ref: triggerRef,
    'aria-haspopup': 'menu',
    'aria-expanded': open,
    'aria-controls': open ? menuId : undefined,
    onClick: () => setMenuOpen(!open),
    onKeyDown: handleTriggerKeyDown,
  };

  return (
    <div ref={rootRef} className={`af-overflow-menu af-menu-anchor ${className}`.trim()} {...rest}>
      {renderTrigger ? (
        renderTrigger(triggerProps, open)
      ) : (
        <Button
          {...triggerProps}
          tier="icon"
          size={size}
          icon="bi-three-dots-vertical"
          aria-label={label}
          title={label}
        />
      )}

      {open && (
        <div
          ref={menuRef}
          id={menuId}
          role="menu"
          aria-label={label}
          className={`af-menu-panel af-menu-panel--${align} af-menu-panel--${itemHeight}${flipAbove ? ' af-menu-panel--above' : ''}`}
          style={{ minWidth }}
          onKeyDown={handleMenuKeyDown}
        >
          {visibleItems.map((item, idx) => {
            if (item.type === 'separator') {
              return <div key={`sep-${idx}`} role="separator" className="af-menu-sep" />;
            }
            if (item.type === 'caption') {
              return (
                <div key={`cap-${idx}`} className="af-menu-cap" role="presentation">
                  {item.label}
                </div>
              );
            }
            if (item.type === 'header') {
              return (
                <div key={`hdr-${idx}`} className="af-menu-header" role="presentation">
                  {item.content}
                </div>
              );
            }
            if (item.type === 'footer') {
              return (
                <div key={`ftr-${idx}`} className="af-menu-footer" role="presentation">
                  {item.content}
                </div>
              );
            }

            const itemClasses = [
              'af-menu-item',
              item.tone === 'danger' ? 'af-menu-item--danger' : '',
            ]
              .filter(Boolean)
              .join(' ');

            const isExternal = item.external || Boolean(item.href && /^https?:\/\//i.test(item.href));

            if (item.type === 'checkbox') {
              return (
                <button
                  key={item.id || `${item.label}-${idx}`}
                  type="button"
                  role="menuitemcheckbox"
                  aria-checked={Boolean(item.checked)}
                  className={itemClasses}
                  disabled={Boolean(item.disabled)}
                  onClick={() => {
                    if (item.disabled) return;
                    item.onClick?.();
                  }}
                >
                  <i
                    className={`bi ${item.checked ? 'bi-check2' : 'bi-check2 af-menu-check-placeholder'}`}
                    aria-hidden="true"
                  />
                  <span className="af-menu-item-body">
                    <span className="af-menu-item-label">{item.label}</span>
                  </span>
                </button>
              );
            }

            if (item.href) {
              return (
                <a
                  key={item.id || `${item.label}-${idx}`}
                  role="menuitem"
                  href={item.href}
                  target={isExternal ? '_blank' : item.target}
                  rel={isExternal ? 'noopener noreferrer' : undefined}
                  className={itemClasses}
                  aria-disabled={item.disabled ? 'true' : undefined}
                  onClick={(e) => {
                    if (item.disabled) {
                      e.preventDefault();
                      return;
                    }
                    item.onClick?.(e);
                    setMenuOpen(false);
                  }}
                >
                  {item.icon && <i className={`bi ${item.icon}`} aria-hidden="true" />}
                  <span className="af-menu-item-body">
                    <span className="af-menu-item-label">{item.label}</span>
                    {item.disabledReason && (
                      <span className="af-menu-item-reason">{item.disabledReason}</span>
                    )}
                  </span>
                  {isExternal && (
                    <i className="bi bi-box-arrow-up-right af-menu-ext" aria-hidden="true" />
                  )}
                </a>
              );
            }

            return (
              <button
                key={item.id || `${item.label}-${idx}`}
                type="button"
                role="menuitem"
                className={itemClasses}
                disabled={Boolean(item.disabled)}
                onClick={() => {
                  if (item.disabled) return;
                  if (!item.keepOpen) setMenuOpen(false);
                  item.onClick?.();
                }}
              >
                {item.icon && <i className={`bi ${item.icon}`} aria-hidden="true" />}
                <span className="af-menu-item-body">
                  <span className="af-menu-item-label">{item.label}</span>
                  {item.disabledReason && (
                    <span className="af-menu-item-reason">{item.disabledReason}</span>
                  )}
                </span>
                {isExternal && (
                  <i className="bi bi-box-arrow-up-right af-menu-ext" aria-hidden="true" />
                )}
              </button>
            );
          })}
        </div>
      )}
    </div>
  );
}
