import React, { useEffect, useId, useMemo, useRef, useState } from 'react';
import { TARGET_TYPES, targetTypeById } from '../data/targetTypes';
import { formatCount, matchesQuery } from '../utils/formatters';

/** Targets grouped by type, in type order, then by name. Unknown types go last. */
export function groupTargets(targets, query = '') {
  const order = new Map(TARGET_TYPES.map((rec, i) => [rec.id, i]));
  const groups = new Map();
  for (const t of targets || []) {
    if (!matchesQuery(`${t.scope_target} ${t.type}`, query)) continue;
    if (!groups.has(t.type)) groups.set(t.type, []);
    groups.get(t.type).push(t);
  }
  return [...groups.entries()]
    .sort(([a], [b]) => (order.get(a) ?? order.size) - (order.get(b) ?? order.size))
    .map(([type, list]) => ({
      type,
      label: targetTypeById(type)?.label || type,
      targets: list.sort((a, b) =>
        String(a.scope_target).localeCompare(String(b.scope_target), undefined, { numeric: true })
      ),
    }));
}

/**
 * The scope target switcher in the target bar: a dropdown with a filter and every target, and a
 * link to the full Scope targets page at the bottom. While something pins the active target
 * (disabledReason) it still opens, says why, and only the link works.
 */
export default function TargetSwitcher({
  activeTarget,
  scopeTargets = [],
  onSelect,
  disabledReason = '',
  manageHref = '#/targets',
}) {
  const [open, setOpen] = useState(false);
  const [query, setQuery] = useState('');
  const [activeId, setActiveId] = useState(null);
  const rootRef = useRef(null);
  const triggerRef = useRef(null);
  const inputRef = useRef(null);
  const listRef = useRef(null);
  const baseId = useId();
  const optionId = (id) => `${baseId}-opt-${id}`;

  const groups = useMemo(() => groupTargets(scopeTargets, query), [scopeTargets, query]);
  const flat = useMemo(() => groups.flatMap((g) => g.targets), [groups]);
  const locked = Boolean(disabledReason);
  const typeTag = targetTypeById(activeTarget.type)?.tag || activeTarget.type;

  const show = () => {
    setQuery('');
    setActiveId(activeTarget.id);
    setOpen(true);
  };
  const hide = ({ refocus = false } = {}) => {
    setOpen(false);
    if (refocus) triggerRef.current?.focus();
  };

  useEffect(() => {
    if (!open) return undefined;
    inputRef.current?.focus();
    const onPointerDown = (e) => {
      if (!rootRef.current?.contains(e.target)) setOpen(false);
    };
    document.addEventListener('pointerdown', onPointerDown);
    return () => document.removeEventListener('pointerdown', onPointerDown);
  }, [open]);

  // The highlighted row stays inside the filtered list and in view.
  useEffect(() => {
    if (!open) return;
    if (!flat.some((t) => t.id === activeId)) {
      setActiveId(flat[0]?.id ?? null);
      return;
    }
    listRef.current
      ?.querySelector('[data-highlighted="true"]')
      ?.scrollIntoView?.({ block: 'nearest' });
  }, [open, flat, activeId]);

  const choose = (target) => {
    if (!target || locked) return;
    hide({ refocus: true });
    onSelect?.(target);
  };

  const handleKeyDown = (e) => {
    if (e.key === 'Escape') {
      e.preventDefault();
      e.stopPropagation();
      hide({ refocus: true });
    }
  };

  const handleInputKeyDown = (e) => {
    const idx = flat.findIndex((t) => t.id === activeId);
    if (e.key === 'Enter') {
      e.preventDefault();
      choose(flat[idx]);
    } else if (flat.length > 0 && (e.key === 'ArrowDown' || e.key === 'ArrowUp')) {
      e.preventDefault();
      const step = e.key === 'ArrowDown' ? 1 : -1;
      setActiveId(flat[(idx + step + flat.length) % flat.length].id);
    }
  };

  return (
    <div
      ref={rootRef}
      className="af-menu-anchor af-target-picker"
      onKeyDown={open ? handleKeyDown : undefined}
      onBlur={(e) => {
        if (open && e.relatedTarget && !rootRef.current?.contains(e.relatedTarget)) setOpen(false);
      }}
    >
      <button
        ref={triggerRef}
        type="button"
        className="af-target-switch"
        aria-label={`Switch scope target, current ${activeTarget.scope_target}`}
        aria-haspopup="dialog"
        aria-expanded={open}
        aria-controls={open ? `${baseId}-panel` : undefined}
        title={activeTarget.scope_target}
        onClick={() => (open ? hide() : show())}
        onKeyDown={(e) => {
          if (e.key === 'ArrowDown' && !open) {
            e.preventDefault();
            show();
          }
        }}
      >
        <span className="af-type-tag">{typeTag}</span>
        <span className="af-target-switch-name">{activeTarget.scope_target}</span>
        <i
          className={`bi ${open ? 'bi-chevron-up' : 'bi-chevron-down'} af-target-switch-chev`}
          aria-hidden="true"
        />
      </button>

      {open && (
        <div
          id={`${baseId}-panel`}
          className="af-menu-panel af-menu-panel--left af-target-menu"
          role="dialog"
          aria-label="Switch scope target"
        >
          {locked && <p className="af-target-menu-note">{disabledReason}</p>}

          <div className="af-target-menu-find">
            <i className="bi bi-search af-targets-search-ico" aria-hidden="true" />
            <input
              ref={inputRef}
              type="search"
              className="af-input af-targets-search-input"
              role="combobox"
              aria-label="Filter scope targets"
              aria-expanded="true"
              aria-autocomplete="list"
              aria-controls={`${baseId}-list`}
              aria-activedescendant={activeId ? optionId(activeId) : undefined}
              placeholder="Filter targets"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              onKeyDown={handleInputKeyDown}
            />
          </div>

          <div
            ref={listRef}
            id={`${baseId}-list`}
            className="af-target-menu-list"
            role="listbox"
            aria-label="Scope targets"
          >
            {groups.map((g) => (
              <div key={g.type} role="group" aria-label={g.label}>
                <div className="af-menu-cap" aria-hidden="true">{g.label}</div>
                {g.targets.map((t) => {
                  const current = t.id === activeTarget.id;
                  return (
                    <div
                      key={t.id}
                      id={optionId(t.id)}
                      role="option"
                      aria-selected={current}
                      aria-disabled={locked || undefined}
                      data-highlighted={t.id === activeId}
                      className="af-menu-item af-target-option"
                      title={t.scope_target}
                      onMouseMove={() => t.id !== activeId && setActiveId(t.id)}
                      onClick={() => choose(t)}
                    >
                      <span className="af-target-option-name">{t.scope_target}</span>
                      {current && <i className="bi bi-check2" aria-hidden="true" />}
                    </div>
                  );
                })}
              </div>
            ))}
            {flat.length === 0 && (
              <p className="af-target-menu-empty">No scope target matches this filter.</p>
            )}
          </div>

          <a className="af-menu-item af-target-menu-manage" href={manageHref} onClick={() => hide()}>
            <i className="bi bi-list-ul" aria-hidden="true" />
            <span className="af-menu-item-label">Manage scope targets</span>
            <span className="af-target-menu-count">{formatCount(scopeTargets.length)}</span>
          </a>
        </div>
      )}
    </div>
  );
}
