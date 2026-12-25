import React, { useCallback, useEffect, useId, useRef, useState } from 'react';
import Button from './Button';

/**
 * Disclosure menu for overflow actions (cards, table rows, toolbar account menu).
 * Supports keyboard navigation (ArrowUp/ArrowDown/Home/End/Escape/Tab), click-outside
 * dismissal, and focus restoration to the trigger button.
 *
 * Items array entries:
 * - { type: 'header', content: ReactNode } (not focusable)
 * - { type: 'caption', label: string } (not focusable)
 * - { type: 'separator' }
 * - { type: 'footer', content: ReactNode } (not focusable)
 * - { id?: string, label: string, icon?: string, href?: string, target?: string,
 *     onClick?: () => void, disabled?: boolean, tone?: 'default'|'danger', external?: boolean }
 */
export default function OverflowMenu({
  items = [],
  label = 'More actions',
  align = 'right',
  itemHeight = 'compact',
  minWidth = 220,
  renderTrigger = null,
  onOpenChange = null,
  className = '',
}) {
  const [open, setOpen] = useState(false);
  const rootRef = useRef(null);
  const triggerRef = useRef(null);
  const menuRef = useRef(null);
  const focusFirstOnOpenRef = useRef(false);
  const menuId = useId();

  const setMenuOpen = useCallback(
    (next, { focusFirst = false, restoreFocus = false } = {}) => {
      focusFirstOnOpenRef.current = focusFirst;
      setOpen(next);
      onOpenChange?.(next);
      if (!next && restoreFocus) {
        requestAnimationFrame(() => {
          triggerRef.current?.focus?.();
        });
      }
    },
    [onOpenChange]
  );

  const getEnabledItems = useCallback(() => {
    if (!menuRef.current) return [];
    return Array.from(menuRef.current.querySelectorAll('[role="menuitem"]')).filter(
      (el) => !el.disabled && el.getAttribute('aria-disabled') !== 'true'
    );
  }, []);

  useEffect(() => {
    if (!open) return;
    if (focusFirstOnOpenRef.current) {
      focusFirstOnOpenRef.current = false;
      requestAnimationFrame(() => {
        const list = getEnabledItems();
        list[0]?.focus?.();
      });
    }
  }, [open, getEnabledItems]);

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
    document.addEventListener('mousedown', handlePointerDown);
    document.addEventListener('keydown', handleKeyDown);
    return () => {
      document.removeEventListener('mousedown', handlePointerDown);
      document.removeEventListener('keydown', handleKeyDown);
    };
  }, [open, setMenuOpen]);

  const handleTriggerKeyDown = (e) => {
    if (e.key === 'ArrowDown' || e.key === 'Enter' || e.key === ' ') {
      e.preventDefault();
      if (!open) {
        setMenuOpen(true, { focusFirst: true });
      } else {
        const list = getEnabledItems();
        list[0]?.focus?.();
      }
    } else if (e.key === 'ArrowUp' && !open) {
      e.preventDefault();
      setMenuOpen(true, { focusFirst: true });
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

  const visibleItems = items.filter(Boolean);

  return (
    <div ref={rootRef} className={`af-overflow-menu ${className}`.trim()}>
      {renderTrigger ? (
        renderTrigger(triggerProps, open)
      ) : (
        <Button
          {...triggerProps}
          tier="icon"
          size="md"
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
          className={`af-menu-panel af-menu-panel--${align} af-menu-panel--${itemHeight}`}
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

            if (item.href) {
              return (
                <a
                  key={item.id || `${item.label}-${idx}`}
                  role="menuitem"
                  href={item.href}
                  target={item.external ? '_blank' : item.target}
                  rel={item.external ? 'noopener noreferrer' : undefined}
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
                  <span className="af-menu-item-label">{item.label}</span>
                  {item.external && (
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
                  setMenuOpen(false);
                  item.onClick?.();
                }}
              >
                {item.icon && <i className={`bi ${item.icon}`} aria-hidden="true" />}
                <span className="af-menu-item-label">{item.label}</span>
                {item.external && (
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
