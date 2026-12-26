import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import Button from './Button';
import FilterBar from './FilterBar';
import { EmptyState } from './StateBlocks';
import useUnsavedGuard from './useUnsavedGuard';
import { formatCount } from '../../utils/formatters';

/**
 * Standard header block for MasterDetail detail panes and Settings panels (BUILD-SPEC 3.10, 3.12).
 */
export function PanelHead({
  title = null,
  lead = null,
  meta = null,
  actions = null,
  className = '',
}) {
  return (
    <div className={`af-panel-head${className ? ` ${className}` : ''}`}>
      <div className="af-panel-head-copy">
        {title && <h3 className="af-panel-head-title">{title}</h3>}
        {lead && <p className="af-panel-head-lead">{lead}</p>}
        {meta && <div className="af-panel-head-meta">{meta}</div>}
      </div>
      {actions && <div className="af-panel-head-actions">{actions}</div>}
    </div>
  );
}

/**
 * MasterDetail (BUILD-SPEC 3.10).
 * Two-pane (and optional three-pane via `third`) layout for record editors and catalogs.
 */
export default function MasterDetail({
  items = [],
  groups = null,
  itemKey = (item, idx) => String(item?.id ?? idx),
  renderItem = null,
  selectedKey = null,
  onSelect = null,
  listHead = null,
  filter = null,
  listFooter = null,
  detail = null,
  third = null,
  listWidth = '22rem',
  thirdWidth = '20rem',
  empty = null,
  dirty = false,
  onSaveBeforeSwitch = null,
  onDiscardBeforeSwitch = null,
  guardDescription = "Your changes haven't been saved.",
  guardBlockedReason = null,
  listAriaLabel = 'Records',
  backLabel = 'Back to list',
  className = '',
}) {
  const [mobileShowDetail, setMobileShowDetail] = useState(Boolean(selectedKey));
  const itemButtonRefs = useRef(new Map());

  const flatItems = useMemo(() => {
    if (Array.isArray(groups) && groups.length > 0) {
      const out = [];
      for (const grp of groups) {
        for (const it of (grp.items || [])) {
          out.push(it);
        }
      }
      return out;
    }
    return Array.isArray(items) ? items : [];
  }, [groups, items]);

  const orderedKeys = useMemo(
    () => flatItems.map((it, idx) => String(itemKey(it, idx))),
    [flatItems, itemKey]
  );

  // Creating clears the selection, and on a narrow window the form must stay in view.
  const creatingRef = useRef(false);
  useEffect(() => {
    if (!selectedKey && !creatingRef.current) {
      setMobileShowDetail(false);
    }
  }, [selectedKey]);
  // Runs after the effect above. A create that opens a dialog leaves the selection as it is.
  useEffect(() => {
    creatingRef.current = false;
  });

  const guard = useUnsavedGuard({
    dirty: Boolean(dirty),
    onSave: onSaveBeforeSwitch,
    onDiscard: onDiscardBeforeSwitch,
    description: guardDescription,
    blockedReason: guardBlockedReason,
    saveLabel: 'Save and switch',
    discardLabel: 'Discard changes',
    keepLabel: 'Keep editing',
  });

  const handleSelectItem = useCallback(
    (key, item) => {
      if (String(key) === String(selectedKey)) {
        setMobileShowDetail(true);
        return;
      }
      guard.request(() => {
        onSelect?.(key, item);
        setMobileShowDetail(true);
      });
    },
    [guard, onSelect, selectedKey]
  );

  const handleCreate = useCallback(() => {
    if (!listHead?.onCreate) return;
    guard.request(() => {
      creatingRef.current = Boolean(selectedKey);
      listHead.onCreate();
      setMobileShowDetail(true);
    });
  }, [guard, listHead, selectedKey]);

  const handleListKeyDown = useCallback(
    (event) => {
      if (orderedKeys.length === 0) return;
      if (event.key !== 'ArrowDown' && event.key !== 'ArrowUp' && event.key !== 'Home' && event.key !== 'End') {
        return;
      }
      const tag = event.target?.tagName?.toLowerCase();
      if (tag === 'input' || tag === 'textarea' || tag === 'select') return;
      event.preventDefault();
      const curIdx = orderedKeys.indexOf(String(selectedKey));
      let nextIdx = 0;
      if (event.key === 'ArrowDown') {
        nextIdx = curIdx < 0 ? 0 : Math.min(orderedKeys.length - 1, curIdx + 1);
      } else if (event.key === 'ArrowUp') {
        nextIdx = curIdx < 0 ? orderedKeys.length - 1 : Math.max(0, curIdx - 1);
      } else if (event.key === 'Home') {
        nextIdx = 0;
      } else if (event.key === 'End') {
        nextIdx = orderedKeys.length - 1;
      }
      const nextKey = orderedKeys[nextIdx];
      const nextItem = flatItems[nextIdx];
      const btn = itemButtonRefs.current.get(nextKey);
      if (btn && typeof btn.focus === 'function') {
        btn.focus();
      }
      if (nextKey !== undefined) {
        handleSelectItem(nextKey, nextItem);
      }
    },
    [flatItems, handleSelectItem, orderedKeys, selectedKey]
  );

  const renderRowButton = (item, idx) => {
    const key = String(itemKey(item, idx));
    const isSelected = selectedKey !== null && selectedKey !== undefined && String(selectedKey) === key;
    const isDirty = isSelected && Boolean(dirty);
    const content = renderItem ? renderItem(item, { selected: isSelected, dirty: isDirty }) : String(key);
    return (
      <button
        key={key}
        ref={(el) => {
          if (el) itemButtonRefs.current.set(key, el);
          else itemButtonRefs.current.delete(key);
        }}
        type="button"
        className={`af-md-item${isSelected ? ' is-selected' : ''}`}
        aria-current={isSelected ? 'true' : undefined}
        onClick={() => handleSelectItem(key, item)}
      >
        {content}
      </button>
    );
  };

  const hasGroups = Array.isArray(groups);
  const totalCount =
    listHead && typeof listHead.count === 'number' ? listHead.count : flatItems.length;

  const hasDetail = Boolean(detail);
  const styleVars = {
    '--af-md-list-w': listWidth,
    ...(third ? { '--af-md-third-w': thirdWidth } : null),
  };

  return (
    <div
      className={`af-md${third ? ' has-third' : ''}${mobileShowDetail ? ' is-detail-open' : ''}${className ? ` ${className}` : ''}`}
      style={styleVars}
    >
      <aside className="af-md-list-pane" aria-label={listAriaLabel} onKeyDown={handleListKeyDown}>
        {listHead && (
          <div className="af-md-list-head">
            <div className="af-md-list-head-title-wrap">
              {listHead.title && <h3 className="af-md-list-title">{listHead.title}</h3>}
              {totalCount !== null && totalCount !== undefined && (
                <span className="af-md-list-count af-tabular">{formatCount(totalCount)}</span>
              )}
            </div>
            <div className="af-md-list-head-actions">
              {listHead.extraActions}
              {listHead.createLabel && listHead.onCreate && (
                <Button
                  tier="primary"
                  size="sm"
                  icon="bi-plus-lg"
                  disabled={Boolean(listHead.createDisabled)}
                  onClick={handleCreate}
                >
                  {listHead.createLabel}
                </Button>
              )}
            </div>
          </div>
        )}

        {filter && (
          <div className="af-md-list-filter">
            <FilterBar preset="simple" {...filter} />
          </div>
        )}

        <div className="af-md-list-scroll">
          {hasGroups ? (
            groups.length === 0 || flatItems.length === 0 ? (
              <div className="af-md-list-empty">
                {listHead?.emptyText || 'No items yet.'}
              </div>
            ) : (
              groups.map((grp) => {
                const grpItems = Array.isArray(grp.items) ? grp.items : [];
                if (grpItems.length === 0 && !grp.showWhenEmpty) return null;
                return (
                  <div key={grp.key} className="af-md-group">
                    <div className="af-md-group-head">
                      <span className="af-md-group-label">{grp.label}</span>
                      <span className="af-md-group-count af-tabular">{formatCount(grpItems.length)}</span>
                    </div>
                    <div className="af-md-group-items">
                      {grpItems.map((it, idx) => renderRowButton(it, idx))}
                    </div>
                  </div>
                );
              })
            )
          ) : flatItems.length === 0 ? (
            <div className="af-md-list-empty">
              {listHead?.emptyText || 'No items yet.'}
            </div>
          ) : (
            <div className="af-md-items">
              {flatItems.map((it, idx) => renderRowButton(it, idx))}
            </div>
          )}
        </div>

        {listFooter && <div className="af-md-list-foot">{listFooter}</div>}
      </aside>

      <section className="af-md-detail-pane">
        <div className="af-md-mobile-back">
          <Button
            tier="link"
            size="sm"
            icon="bi-arrow-left"
            onClick={() => guard.request(() => setMobileShowDetail(false))}
          >
            {backLabel}
          </Button>
        </div>

        {guard.node && <div className="af-md-guard-wrap">{guard.node}</div>}

        {hasDetail ? (
          <div className="af-md-detail-scroll">{detail}</div>
        ) : empty ? (
          <div className="af-md-empty-wrap">
            <EmptyState
              title={empty.title}
              description={empty.description}
              action={empty.action}
            />
          </div>
        ) : null}
      </section>

      {third && <aside className="af-md-third-pane">{third}</aside>}
    </div>
  );
}
