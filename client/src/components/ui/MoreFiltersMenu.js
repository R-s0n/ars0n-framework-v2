import React, { useEffect, useId, useRef, useState } from 'react';
import Button from './Button';
import { formatCount } from '../../utils/formatters';

function formatOptionLabel(opt) {
  if (opt.count !== undefined && opt.count !== null) {
    return `${opt.label} (${formatCount(opt.count)})`;
  }
  return opt.label;
}

export function isFacetActive(facet) {
  if (!facet) return false;
  const kind = facet.kind || 'select';
  if (kind === 'toggle') return Boolean(facet.value);
  if (kind === 'range') {
    const minSet = facet.value?.min !== '' && facet.value?.min !== null && facet.value?.min !== undefined;
    const maxSet = facet.value?.max !== '' && facet.value?.max !== null && facet.value?.max !== undefined;
    return minSet || maxSet;
  }
  if (kind === 'chips') {
    if (facet.value instanceof Set) return facet.value.size > 0;
    if (Array.isArray(facet.value)) return facet.value.length > 0;
    if (facet.value !== undefined && facet.value !== null && facet.value !== '' && facet.value !== 'all') {
      return true;
    }
    return Array.isArray(facet.options) && facet.options.some((o) => Boolean(o.pressed || o.active));
  }
  const defaultVal = facet.defaultValue !== undefined ? facet.defaultValue : (facet.options?.[0]?.value ?? '');
  return facet.value !== undefined && facet.value !== null && String(facet.value) !== String(defaultVal);
}

export function clearFacetValue(facet) {
  if (!facet) return;
  if (typeof facet.onClear === 'function') {
    facet.onClear();
    return;
  }
  const kind = facet.kind || 'select';
  if (kind === 'toggle') {
    facet.onChange?.(false);
    return;
  }
  if (kind === 'range') {
    facet.onChange?.({ min: '', max: '' });
    return;
  }
  if (kind === 'chips') {
    if (facet.value instanceof Set) {
      facet.onChange?.(new Set());
    } else if (Array.isArray(facet.value)) {
      facet.onChange?.([]);
    } else if (facet.onChange) {
      facet.onChange('');
    } else if (Array.isArray(facet.options)) {
      for (const opt of facet.options) {
        if (opt.pressed || opt.active) {
          (opt.onToggle || opt.onClick)?.();
        }
      }
    }
    return;
  }
  const defaultVal = facet.defaultValue !== undefined ? facet.defaultValue : (facet.options?.[0]?.value ?? '');
  facet.onChange?.(defaultVal);
}

/**
 * Overflow popover for facets past FilterBar's inline limit (BUILD-SPEC 3.5.6).
 * Trigger reads "More filters" or "More filters (N active)". Applies changes live.
 */
export default function MoreFiltersMenu({ facets = [], className = '' }) {
  const [open, setOpen] = useState(false);
  const rootRef = useRef(null);
  const triggerRef = useRef(null);
  const panelId = useId();

  const activeCount = facets.reduce((sum, f) => sum + (isFacetActive(f) ? 1 : 0), 0);

  const closeMenu = ({ restoreFocus = false } = {}) => {
    setOpen(false);
    if (restoreFocus) {
      requestAnimationFrame(() => {
        triggerRef.current?.focus?.();
      });
    }
  };

  useEffect(() => {
    if (!open) return undefined;
    const handlePointerDown = (event) => {
      if (rootRef.current && !rootRef.current.contains(event.target)) {
        setOpen(false);
      }
    };
    const handleKeyDown = (event) => {
      if (event.key === 'Escape') {
        event.preventDefault();
        event.stopPropagation();
        closeMenu({ restoreFocus: true });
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
  }, [open]);

  if (!Array.isArray(facets) || facets.length === 0) return null;

  const triggerLabel = activeCount > 0 ? `More filters (${activeCount} active)` : 'More filters';

  const handleClearPanel = () => {
    for (const f of facets) {
      if (isFacetActive(f)) clearFacetValue(f);
    }
  };

  const handleChipClick = (facet, opt) => {
    if (opt.onToggle || opt.onClick) {
      (opt.onToggle || opt.onClick)();
      return;
    }
    if (facet.value instanceof Set) {
      const next = new Set(facet.value);
      if (next.has(opt.value)) next.delete(opt.value);
      else next.add(opt.value);
      facet.onChange?.(next);
      return;
    }
    if (Array.isArray(facet.value)) {
      const exists = facet.value.includes(opt.value);
      const next = exists
        ? facet.value.filter((v) => v !== opt.value)
        : [...facet.value, opt.value];
      facet.onChange?.(next);
      return;
    }
    const nextVal = String(facet.value) === String(opt.value) ? '' : opt.value;
    facet.onChange?.(nextVal);
  };

  const isChipSelected = (facet, opt) => {
    if (opt.pressed !== undefined) return Boolean(opt.pressed);
    if (opt.active !== undefined) return Boolean(opt.active);
    if (facet.value instanceof Set) return facet.value.has(opt.value);
    if (Array.isArray(facet.value)) return facet.value.includes(opt.value);
    return String(facet.value ?? '') === String(opt.value);
  };

  return (
    <div ref={rootRef} className={`af-popover-anchor ${className}`.trim()}>
      <Button
        ref={triggerRef}
        tier="secondary"
        size="sm"
        aria-haspopup="dialog"
        aria-expanded={open}
        aria-controls={open ? panelId : undefined}
        onClick={() => setOpen((prev) => !prev)}
      >
        {triggerLabel}
      </Button>

      {open && (
        <div
          id={panelId}
          role="dialog"
          aria-label="More filters"
          className="af-more-filters-panel"
        >
          {facets.map((facet) => {
            const kind = facet.kind || 'select';
            const inputId = `${panelId}-${facet.key}`;
            return (
              <div key={facet.key} className="af-more-filters-block">
                {kind !== 'toggle' && (
                  <label htmlFor={kind === 'select' ? inputId : undefined} className="af-more-filters-label">
                    {facet.label}
                  </label>
                )}

                {kind === 'select' && (
                  <select
                    id={inputId}
                    className="af-filter-select"
                    aria-label={facet.label}
                    value={facet.value ?? ''}
                    onChange={(e) => facet.onChange?.(e.target.value)}
                  >
                    {(facet.options || []).map((opt) => (
                      <option key={String(opt.value)} value={opt.value}>
                        {formatOptionLabel(opt)}
                      </option>
                    ))}
                  </select>
                )}

                {kind === 'chips' && (
                  <div className="af-filter-chips" role="group" aria-label={facet.label}>
                    {(facet.options || []).map((opt) => {
                      const pressed = isChipSelected(facet, opt);
                      return (
                        <button
                          key={String(opt.key ?? opt.value)}
                          type="button"
                          className={`af-chip ${pressed ? 'is-active' : ''}`.trim()}
                          aria-pressed={pressed}
                          onClick={() => handleChipClick(facet, opt)}
                        >
                          <span>{opt.label}</span>
                          {opt.count !== undefined && opt.count !== null && (
                            <span className="af-num af-cell-muted">{formatCount(opt.count)}</span>
                          )}
                        </button>
                      );
                    })}
                  </div>
                )}

                {kind === 'toggle' && (
                  <label className="af-more-filters-toggle" htmlFor={inputId}>
                    <input
                      id={inputId}
                      type="checkbox"
                      className="form-check-input"
                      checked={Boolean(facet.value)}
                      onChange={(e) => facet.onChange?.(e.target.checked)}
                    />
                    <span>{facet.toggleLabel || facet.label}</span>
                  </label>
                )}

                {kind === 'range' && (
                  <div className="af-more-filters-range">
                    <input
                      type="number"
                      className="af-filter-search-input"
                      placeholder={facet.minPlaceholder || 'Min'}
                      aria-label={`${facet.label} minimum`}
                      value={facet.value?.min ?? ''}
                      onChange={(e) =>
                        facet.onChange?.({ ...(facet.value || {}), min: e.target.value })
                      }
                    />
                    <input
                      type="number"
                      className="af-filter-search-input"
                      placeholder={facet.maxPlaceholder || 'Max'}
                      aria-label={`${facet.label} maximum`}
                      value={facet.value?.max ?? ''}
                      onChange={(e) =>
                        facet.onChange?.({ ...(facet.value || {}), max: e.target.value })
                      }
                    />
                  </div>
                )}
              </div>
            );
          })}

          <div className="af-more-filters-foot">
            <Button
              tier="secondary"
              size="sm"
              onClick={() => closeMenu({ restoreFocus: true })}
            >
              Done
            </Button>
            {activeCount > 0 && (
              <Button tier="link" size="sm" onClick={handleClearPanel}>
                Clear these {activeCount}
              </Button>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
