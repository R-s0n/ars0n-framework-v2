import React, { useId, useRef } from 'react';

function formatTabCount(count) {
  if (typeof count === 'number' && Number.isFinite(count)) {
    return count.toLocaleString('en-US');
  }
  return count;
}

export default function Tabs({
  tabs = [],
  active = undefined,
  value = undefined,
  onChange,
  idPrefix = null,
  ariaLabel = undefined,
  className = '',
  ...rest
}) {
  const autoPrefix = useId();
  const prefix = idPrefix || autoPrefix;
  const tabRefs = useRef([]);

  const selectedKey = active !== undefined ? active : value;
  const normalizedTabs = tabs.map((tab) => {
    const key = tab.id !== undefined ? tab.id : tab.value;
    return {
      ...tab,
      key,
      tabId: tab.tabId || `${prefix}-tab-${key}`,
      panelId: tab.panelId || `${prefix}-panel-${key}`,
    };
  });

  const enabledIndices = [];
  normalizedTabs.forEach((tab, index) => {
    if (!tab.disabled) enabledIndices.push(index);
  });

  const activeIndex = normalizedTabs.findIndex((tab) => tab.key === selectedKey && !tab.disabled);
  const focusableIndex = activeIndex >= 0 ? activeIndex : (enabledIndices[0] ?? -1);

  const activateIndex = (targetIndex) => {
    if (targetIndex < 0 || targetIndex >= normalizedTabs.length) return;
    const target = normalizedTabs[targetIndex];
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

  const listAriaLabel = rest['aria-label'] ?? ariaLabel;
  const classes = ['af-tabs', className].filter(Boolean).join(' ');

  return (
    <div
      className={classes}
      role="tablist"
      aria-label={listAriaLabel}
      {...rest}
    >
      {normalizedTabs.map((tab, index) => {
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
          </button>
        );
      })}
    </div>
  );
}
