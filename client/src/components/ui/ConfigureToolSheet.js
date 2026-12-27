import React, { useEffect, useMemo, useState } from 'react';
import AppModal from './AppModal';
import Button from './Button';
import Callout from './Callout';
import DataTable from './DataTable';
import InlineConfirm from './InlineConfirm';
import SegmentedControl from './SegmentedControl';
import Tabs from './Tabs';
import { LoadingState, ErrorBanner } from './StateBlocks';

const KIND_ORDER = {
  targets: 1,
  list: 2,
  lists: 2,
  exclusions: 3,
  options: 4,
  'what-runs': 5,
};

function sortTabsByKind(rawTabs) {
  const list = Array.isArray(rawTabs) ? rawTabs.filter(Boolean) : [];
  return list
    .map((tab, index) => ({
      ...tab,
      __order: KIND_ORDER[tab.kind] ?? (10 + index),
      __idx: index,
    }))
    .sort((a, b) => (a.__order !== b.__order ? a.__order - b.__order : a.__idx - b.__idx));
}

/**
 * Single A4 configuration sheet shell (BUILD-SPEC 3.9).
 * Fixed tab order, single Save model, Reset to defaults InlineConfirm, unsaved guard.
 */
function ConfigureToolSheet({
  show = false,
  onHide,
  title,
  lead = null,
  size = 'lg',
  tabs = null,
  rail = null,
  consumes = null,
  activeConsume = null,
  onConsumeChange = null,
  strip = null,
  draft = null,
  saveLabel = 'Save',
  saveDisabled = false,
  showSave = true,
  showReset = true,
  onSaveAndScan = null,
  saveAndScanLabel = 'Save and scan',
  saveAndScanDisabled = false,
  metaText = null,
  guardDescription = "Your changes haven't been saved.",
  activeTab: controlledActiveTab = undefined,
  onActiveTabChange = null,
  headerActions = null,
  children = null,
  className = '',
}) {
  const [confirmReset, setConfirmReset] = useState(false);
  const [activeListKey, setActiveListKey] = useState(null);

  // Fold 3 or more 'list' tabs into one 'Lists N' tab per BUILD-SPEC 3.9.2
  const normalizedTabs = useMemo(() => {
    const ordered = sortTabsByKind(tabs);
    const listKindTabs = ordered.filter((t) => t.kind === 'list');
    if (listKindTabs.length < 3) return ordered;

    const result = [];
    let inserted = false;
    for (const tab of ordered) {
      if (tab.kind === 'list') {
        if (!inserted) {
          inserted = true;
          result.push({
            key: '__lists__',
            kind: 'lists',
            label: 'Lists',
            count: listKindTabs.length,
            dirty: listKindTabs.some((lt) => lt.dirty || draft?.dirtyTabs?.has(lt.key)),
            __foldedLists: listKindTabs,
          });
        }
      } else {
        result.push(tab);
      }
    }
    return result;
  }, [tabs, draft?.dirtyTabs]);

  const navItems = useMemo(
    () => (Array.isArray(rail) && rail.length > 0 ? rail.filter(Boolean) : normalizedTabs),
    [rail, normalizedTabs]
  );

  const [internalActiveTab, setInternalActiveTab] = useState(() => navItems[0]?.key || '');
  const currentTabKey = controlledActiveTab !== undefined
    ? controlledActiveTab
    : (navItems.some((t) => t.key === internalActiveTab) ? internalActiveTab : (navItems[0]?.key || ''));

  const setCurrentTab = (nextKey) => {
    setActiveListKey(null);
    if (controlledActiveTab === undefined) setInternalActiveTab(nextKey);
    onActiveTabChange?.(nextKey);
  };

  useEffect(() => {
    if (show) {
      setConfirmReset(false);
      setActiveListKey(null);
      if (navItems.length > 0 && controlledActiveTab === undefined) {
        setInternalActiveTab(navItems[0].key);
      }
    }
  }, [show, title]); // eslint-disable-line react-hooks/exhaustive-deps

  const activeItem = navItems.find((t) => t.key === currentTabKey) || navItems[0] || null;
  const isRailLayout = Array.isArray(rail) && rail.length > 0;

  const dirty = Boolean(draft?.dirty);
  const saving = Boolean(draft?.saving);
  const blockedReason = draft?.blockedReason || null;
  // After a failed load the draft is empty, so saving it would overwrite the stored settings.
  const notLoaded = draft?.status === 'loading' || draft?.status === 'error';
  const isSaveDisabled = Boolean(saving || saveDisabled || blockedReason || notLoaded);

  const handleSave = async () => {
    if (!draft?.save || isSaveDisabled) return false;
    setConfirmReset(false);
    return draft.save();
  };

  const handleSaveAndScan = async () => {
    if (!onSaveAndScan || isSaveDisabled || saveAndScanDisabled) return;
    setConfirmReset(false);
    const ok = draft?.save ? await draft.save() : true;
    if (ok) {
      onSaveAndScan();
    }
  };

  const computedMeta = useMemo(() => {
    if (blockedReason) {
      return <span className="af-config-blocked">{blockedReason}</span>;
    }
    if (draft?.saveNotice && !dirty) {
      const isWarn = draft.saveNoticeTone === 'warning';
      return (
        <span className={`af-config-saved${isWarn ? ' af-config-saved--warn' : ''}`}>
          <i className={`bi ${isWarn ? 'bi-exclamation-circle-fill' : 'bi-check-circle-fill'}`} aria-hidden="true" />
          <span>{isWarn ? 'Saved with warnings' : 'Saved'}</span>
        </span>
      );
    }
    const base = metaText !== null && metaText !== undefined
      ? metaText
      : (draft && typeof draft.optionCount === 'number' && draft.optionCount > 0
          ? `${draft.setCount ?? 0} of ${draft.optionCount} options set`
          : '');
    if (dirty) {
      return base ? `${base} \u00b7 Unsaved changes` : 'Unsaved changes';
    }
    return base || null;
  }, [blockedReason, metaText, draft, dirty]);

  const tabBar = !isRailLayout && normalizedTabs.length > 1 ? (
    <Tabs
      tabs={normalizedTabs.map((t) => ({
        key: t.key,
        label: t.label,
        count: t.count,
        dirty: Boolean(t.dirty || draft?.dirtyTabs?.has(t.key)),
        disabled: Boolean(t.disabled),
      }))}
      active={currentTabKey}
      onChange={setCurrentTab}
    />
  ) : null;

  const renderFoldedLists = (listTabs) => {
    const picked = activeListKey ? listTabs.find((lt) => lt.key === activeListKey) : null;
    if (picked) {
      return (
        <div className="d-flex flex-column gap-3">
          <div className="d-flex align-items-center gap-2">
            <Button tier="link" size="sm" icon="bi-arrow-left" onClick={() => setActiveListKey(null)}>
              Back to lists
            </Button>
            <strong style={{ fontSize: 'var(--font-size-14)' }}>{picked.label}</strong>
          </div>
          {typeof picked.render === 'function' ? picked.render() : picked.content}
        </div>
      );
    }

    const rows = listTabs.map((lt) => ({
      key: lt.key,
      label: lt.label,
      selected: lt.selectedSummary || (lt.count !== undefined ? String(lt.count) : 'Default'),
      size: lt.sizeSummary || '-',
    }));

    return (
      <DataTable
        tableId="config-folded-lists"
        noun={{ one: 'list', many: 'lists' }}
        rows={rows}
        rowKey={(r) => r.key}
        filter={false}
        columnsMenu={false}
        columnCap={Infinity}
        columns={[
          { key: 'label', label: 'List', type: 'text', accessor: (r) => r.label },
          { key: 'selected', label: 'Selected', type: 'text', accessor: (r) => r.selected },
          { key: 'size', label: 'Size', type: 'text', accessor: (r) => r.size },
          {
            key: 'change',
            label: 'Change',
            type: 'text',
            sortable: false,
            render: (r) => (
              <Button tier="secondary" size="sm" onClick={() => setActiveListKey(r.key)}>
                Change
              </Button>
            ),
          },
        ]}
      />
    );
  };

  const renderActiveContent = () => {
    if (draft?.status === 'loading') {
      return <LoadingState label={`Loading ${title || 'configuration'}\u2026`} />;
    }
    if (draft?.status === 'error') {
      return (
        <ErrorBanner
          error={draft.loadError || 'Could not load this configuration.'}
          onRetry={draft.reload}
        />
      );
    }
    if (!activeItem) return children;

    const showConsumes = activeItem.kind === 'targets' && Array.isArray(consumes) && consumes.length >= 2;
    const itemContent = activeItem.__foldedLists
      ? renderFoldedLists(activeItem.__foldedLists)
      : (typeof activeItem.render === 'function' ? activeItem.render() : activeItem.content);

    return (
      <div className="d-flex flex-column gap-3">
        {showConsumes && (
          <div className="d-flex align-items-center gap-3 flex-wrap">
            <span className="af-config-consumes-label">Run against</span>
            <SegmentedControl
              ariaLabel="Run against"
              value={activeConsume ?? consumes[0].key}
              onChange={(val) => onConsumeChange?.(val)}
              options={consumes.map((c) => ({
                value: c.key,
                label: c.count !== undefined ? `${c.label} ${c.count}` : c.label,
              }))}
            />
          </div>
        )}
        {itemContent}
      </div>
    );
  };

  const renderFeedback = () => {
    if (!draft) return null;
    const showNotice = Boolean(draft.saveNotice && (!dirty || draft.saveNoticeTone === 'warning'));
    if (!draft.saveError && !showNotice) return null;
    return (
      <div className="mb-3 d-flex flex-column gap-2" role="status" aria-live="polite">
        {draft.saveError && (
          <Callout tone="danger" compact>
            {draft.saveError}
          </Callout>
        )}
        {showNotice && (
          <Callout tone={draft.saveNoticeTone || 'success'} compact>
            {draft.saveNotice}
          </Callout>
        )}
      </div>
    );
  };

  const footerActions = ({ requestClose }) => (
    confirmReset ? (
      <InlineConfirm
        open
        tone="primary"
        title="Reset all options to their defaults?"
        body="Nothing is saved until you click Save."
        confirmLabel="Reset to defaults"
        cancelLabel="Cancel"
        onConfirm={() => {
          draft?.resetToDefaults?.();
          setConfirmReset(false);
        }}
        onCancel={() => setConfirmReset(false)}
      />
    ) : (
      <>
        {showSave && (
          <Button
            tier="primary"
            size="lg"
            busy={saving}
            disabled={isSaveDisabled}
            onClick={handleSave}
            title={blockedReason || undefined}
          >
            {saving ? 'Saving\u2026' : saveLabel}
          </Button>
        )}
        {onSaveAndScan && (
          <Button
            tier="secondary"
            size="lg"
            disabled={isSaveDisabled || saveAndScanDisabled}
            onClick={handleSaveAndScan}
          >
            {saveAndScanLabel}
          </Button>
        )}
        {showReset && draft?.resetToDefaults && (
          <Button
            tier="secondary"
            size="lg"
            disabled={saving || notLoaded}
            onClick={() => setConfirmReset(true)}
          >
            Reset to defaults
          </Button>
        )}
        <Button
          tier="link"
          size="lg"
          disabled={saving}
          onClick={() => {
            setConfirmReset(false);
            requestClose();
          }}
        >
          {dirty ? 'Cancel' : 'Close'}
        </Button>
      </>
    )
  );

  return (
    <AppModal
      show={show}
      onHide={onHide}
      size={size}
      title={title}
      lead={lead}
      headerActions={headerActions}
      tabs={tabBar}
      tools={strip}
      bodyFlush={isRailLayout}
      dirty={dirty}
      onSaveFromGuard={showSave ? handleSave : null}
      onDiscardFromGuard={() => draft?.discard?.()}
      guardDescription={guardDescription}
      guardBlockedReason={blockedReason}
      footerActions={footerActions}
      footerMeta={confirmReset ? null : computedMeta}
      className={className}
    >
      {isRailLayout ? (
        <div className="af-config-rail-layout">
          <nav className="af-config-rail" aria-label="Configuration sections">
            {navItems.map((item) => {
              const isSelected = item.key === currentTabKey;
              const isDirtyItem = Boolean(item.dirty || draft?.dirtyTabs?.has(item.key));
              return (
                <button
                  key={item.key}
                  type="button"
                  className={`af-config-rail-item${isSelected ? ' is-selected' : ''}`}
                  aria-current={isSelected ? 'page' : undefined}
                  onClick={() => setCurrentTab(item.key)}
                >
                  <span className="af-config-rail-label">{item.label}</span>
                  {item.count !== undefined && item.count !== null && (
                    <span className="af-config-rail-count af-tabular">{item.count}</span>
                  )}
                  {isDirtyItem && (
                    <>
                      <span className="af-tab-dirty-dot" aria-hidden="true" />
                      <span className="visually-hidden"> has unsaved changes</span>
                    </>
                  )}
                </button>
              );
            })}
          </nav>
          <div className="af-config-rail-body">
            {renderFeedback()}
            {renderActiveContent()}
          </div>
        </div>
      ) : (
        <div className="pt-3">
          {renderFeedback()}
          {renderActiveContent()}
        </div>
      )}
    </AppModal>
  );
}

export default ConfigureToolSheet;
