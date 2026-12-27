import React, { useId, useMemo, useRef } from 'react';
import OverflowMenu from './OverflowMenu';

function formatTabCount(count) {
  if (typeof count === 'number' && Number.isFinite(count)) {
    return count.toLocaleString('en-US');
  }
  return count;
}

/**
 * Underline Tabs with optional overflow ("More views N") and pinnedLast tab ("Raw output")
 * per BUILD-SPEC 3.1.18, plus dirty dot indicators for A4 sheets (3.9.4).
 */
export default function Tabs({
  tabs = [],
  active = undefined,
  value = undefined,
  onChange,
  overflowAfter = null,
  pinnedLast = null,
  moreLabel = 'More views',
  idPrefix = null,
  ariaLabel = undefined,
  className = '',
  ...rest
}) {
  const autoPrefix = useId();
  const prefix = idPrefix || autoPrefix;
  const tabRefs = useRef([]);

  const selectedKey = active !== undefined ? active : value;

  const { inlineTabs, overflowTabs, pinnedTab } = useMemo(() => {
    const normalized = (Array.isArray(tabs) ? tabs : []).map((tab) => {
      const key = tab.id !== undefined ? tab.id : (tab.key !== undefined ? tab.key : tab.value);
      return {
        ...tab,
        key,
        tabId: tab.tabId || `${prefix}-tab-${key}`,
        panelId: tab.panelId || `${prefix}-panel-${key}`,
      };
    });

    let pinned = null;
    let regular = normalized;
    if (pinnedLast) {
      if (typeof pinnedLast === 'string') {
        pinned = normalized.find((t) => t.key === pinnedLast) || null;
        regular = normalized.filter((t) => t.key !== pinnedLast);
      } else if (typeof pinnedLast === 'object') {
        const pKey = pinnedLast.id ?? pinnedLast.key ?? pinnedLast.value ?? 'raw';
        pinned = {
          ...pinnedLast,
          key: pKey,
          tabId: pinnedLast.tabId || `${prefix}-tab-${pKey}`,
          panelId: pinnedLast.panelId || `${prefix}-panel-${pKey}`,
        };
        regular = normalized.filter((t) => t.key !== pKey);
      }
    }

    if (typeof overflowAfter === 'number' && overflowAfter > 0 && regular.length > overflowAfter) {
      return {
        inlineTabs: regular.slice(0, overflowAfter),
        overflowTabs: regular.slice(overflowAfter),
        pinnedTab: pinned,
      };
    }

    return {
      inlineTabs: regular,
      overflowTabs: [],
      pinnedTab: pinned,
    };
  }, [tabs, overflowAfter, pinnedLast, prefix]);

  const directTabs = useMemo(
    () => (pinnedTab ? [...inlineTabs, pinnedTab] : inlineTabs),
    [inlineTabs, pinnedTab]
  );

  const enabledIndices = [];
  directTabs.forEach((tab, index) => {
    if (!tab.disabled) enabledIndices.push(index);
  });

  const activeIndex = directTabs.findIndex((tab) => tab.key === selectedKey && !tab.disabled);
  const focusableIndex = activeIndex >= 0 ? activeIndex : (enabledIndices[0] ?? -1);

  const activateIndex = (targetIndex) => {
    if (targetIndex < 0 || targetIndex >= directTabs.length) return;
    const target = directTabs[targetIndex];
    if (!target || target.disabled) return;
    if (onChange && target.key !== selectedKey) {
      onChange(target.key);
    }
    const el = tabRefs.current[targetIndex];
    if (el) {
      if (typeof el.focus === 'function') el.focus();
      if (typeof el.scrollIntoView === 'function') {
        el.scrollIntoView({ block: 'nearest', inline: 'nearest' });
      }
    }
  };

  const handleKeyDown = (event, currentIndex) => {
    if (enabledIndices.length === 0) return;
    const pos = enabledIndices.indexOf(currentIndex);

    if (event.key === 'ArrowRight') {
      event.preventDefault();
      const nextPos = pos >= 0 ? (pos + 1) % enabledIndices.length : 0;
      activateIndex(enabledIndices[nextPos]);
    } else if (event.key === 'ArrowLeft') {
      event.preventDefault();
      const prevPos = pos >= 0 ? (pos - 1 + enabledIndices.length) % enabledIndices.length : enabledIndices.length - 1;
      activateIndex(enabledIndices[prevPos]);
    } else if (event.key === 'Home') {
      event.preventDefault();
      activateIndex(enabledIndices[0]);
    } else if (event.key === 'End') {
      event.preventDefault();
      activateIndex(enabledIndices[enabledIndices.length - 1]);
    }
  };

  const activeOverflowTab = overflowTabs.find((t) => t.key === selectedKey) || null;

  const renderTabButton = (tab, index) => {
    const isSelected = tab.key === selectedKey;
    const showCount = tab.count !== undefined && tab.count !== null;
    return (
      <button
        key={tab.key}
        ref={(el) => {
          tabRefs.current[index] = el;
        }}
        id={tab.tabId}
        type="button"
        role="tab"
        aria-selected={isSelected ? 'true' : 'false'}
        aria-controls={tab.panelId}
        tabIndex={index === focusableIndex ? 0 : -1}
        disabled={Boolean(tab.disabled)}
        className="af-tab"
        onClick={() => {
          if (!tab.disabled) {
            if (onChange && tab.key !== selectedKey) {
              onChange(tab.key);
            }
            const el = tabRefs.current[index];
            if (el && typeof el.scrollIntoView === 'function') {
              el.scrollIntoView({ block: 'nearest', inline: 'nearest' });
            }
          }
        }}
        onKeyDown={(event) => handleKeyDown(event, index)}
      >
        <span>{tab.label}</span>
        {showCount && (
          <span className="af-tab-count">{formatTabCount(tab.count)}</span>
        )}
        {tab.dirty && (
          <>
            <span className="af-tab-dirty-dot" aria-hidden="true" />
            <span className="visually-hidden"> has unsaved changes</span>
          </>
        )}
      </button>
    );
  };

  const listAriaLabel = rest['aria-label'] ?? ariaLabel;
  const classes = ['af-tabs', className].filter(Boolean).join(' ');

  return (
    <div
      className={classes}
      role="tablist"
      aria-label={listAriaLabel}
      {...rest}
    >
      {inlineTabs.map((tab, idx) => renderTabButton(tab, idx))}

      {overflowTabs.length > 0 && (
        <OverflowMenu
          size="sm"
          align="left"
          label={`${moreLabel} ${overflowTabs.length}`}
          className="af-tabs-more"
          items={overflowTabs.map((tab) => ({
            id: tab.key,
            label:
              tab.count !== undefined && tab.count !== null
                ? `${tab.label} (${formatTabCount(tab.count)})`
                : tab.label,
            disabled: Boolean(tab.disabled),
            onClick: () => onChange?.(tab.key),
          }))}
          renderTrigger={(triggerProps) => (
            <button
              {...triggerProps}
              type="button"
              className={`af-tab af-tab-more${activeOverflowTab ? ' is-selected' : ''}`}
              aria-current={activeOverflowTab ? 'page' : undefined}
            >
              <span>{moreLabel}</span>
              <span className="af-tab-count">{overflowTabs.length}</span>
              <i className="bi bi-chevron-down" aria-hidden="true" />
            </button>
          )}
        />
      )}

      {pinnedTab && renderTabButton(pinnedTab, inlineTabs.length)}
    </div>
  );
}
