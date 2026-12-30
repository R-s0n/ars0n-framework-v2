import React, { createContext, useContext, useEffect, useRef, useState } from 'react';
import { FAILURE_DURATION, showToast, dismissToast } from '../components/ui/ToastProvider';
import { TOOL_NAMES, defaultSectionLabelFor } from '../data/toolNames';
import { mapServerStop } from './activityMapper';
import { partialTitle } from './unprovenRun';
import { explainStartError } from './scanErrors';
import { onScanStartError } from '../utils/apiClient';
import { formatCount } from '../utils/formatters';
import { formatFreshCountTitle } from '../utils/freshDates';

const ScanStoreContext = createContext(null);

const ASSET_CHANGE_SECTIONS = new Set([
  'network-ranges',
  'root-domains-no-key',
  'root-domains-api-key',
  'consolidate-root-domains',
  'active-enumeration',
  'subdomain-scraping',
  'brute-force',
  'javascript-discovery',
  'live-web-servers',
  'consolidate-round-1',
  'consolidate-round-2',
  'consolidate-round-3',
]);

function sectionIdFromKey(sectionKey) {
  const raw = String(sectionKey || '').trim();
  if (!raw) return '';
  const parts = raw.split('/');
  return parts.length >= 2 ? parts[1] : raw;
}

function formatToolFinishLine(tools) {
  const list = Array.isArray(tools) ? tools.filter(Boolean) : [];
  if (list.length === 0) return 'Just finished';
  if (list.length === 1) return `${list[0]} just finished`;
  if (list.length === 2) return `${list[0]} and ${list[1]} just finished`;
  return `${list.slice(0, 2).join(', ')} and ${list.length - 2} more just finished`;
}

function matchStepFreshCounts(stepsMap, sectionKey, scanToolKey) {
  if (!stepsMap || typeof stepsMap !== 'object') return null;
  // CeWL collects the words, this run tries them. The lesson has one step for both.
  const toolKey = scanToolKey === 'shufflednscustom' ? 'cewl' : scanToolKey;
  const fullKey = sectionKey && toolKey ? `${sectionKey}/${toolKey}` : '';
  if (fullKey && stepsMap[fullKey]) return { key: fullKey, ...stepsMap[fullKey] };
  const suffix = toolKey ? `/${toolKey}` : '';
  if (suffix) {
    for (const [k, v] of Object.entries(stepsMap)) {
      if (k === toolKey || k.endsWith(suffix)) {
        return { key: k, ...v };
      }
    }
  }
  return null;
}

export function useScanStoreContext() {
  return useContext(ScanStoreContext);
}

function summarizeBatchLocations(records) {
  const targets = new Set(records.map((r) => r.targetLabel).filter(Boolean));
  const sections = new Set(records.map((r) => r.sectionLabel).filter(Boolean));
  if (targets.size <= 1 && sections.size === 1) {
    const sec = [...sections][0];
    const tgt = [...targets][0];
    return tgt ? `${sec} on ${tgt}` : sec;
  }
  if (targets.size === 1) {
    return [...targets][0];
  }
  return `${Math.max(1, targets.size)} targets`;
}


function formatNamesList(records) {
  const labels = records.map((r) => r.jobLabel || r.name);
  if (labels.length <= 3) return labels.join(', ');
  const firstThree = labels.slice(0, 3).join(', ');
  return `${firstThree} and ${labels.length - 3} more`;
}

function ScanAnnouncer({ store, onNavigateSection, onOpenActivity, onOpenAssetList, onFreshFinds }) {
  const [politeText, setPoliteText] = useState('');
  const [alertText, setAlertText] = useState('');
  const [freshPopup, setFreshPopup] = useState(null);
  const batchStateRef = useRef(new Map());
  const fetchedStateKeysRef = useRef(new Set());
  const freshAnnouncedRef = useRef(false);
  const onOpenAssetListRef = useRef(onOpenAssetList);
  onOpenAssetListRef.current = onOpenAssetList;
  const onNavigateSectionRef = useRef(onNavigateSection);
  onNavigateSectionRef.current = onNavigateSection;
  const onFreshFindsRef = useRef(onFreshFinds);
  onFreshFindsRef.current = onFreshFinds;

  const dismissFreshPopup = () => {
    setFreshPopup(null);
    freshAnnouncedRef.current = false;
  };

  useEffect(() => {
    if (!store) return undefined;
    return store.onTransition((event) => {
      const { to, scan, record, batchId, visible } = event;
      const label = scan.jobLabel || scan.name;
      const sectionTitle = scan.sectionLabel || '';

      // Fetch GET /api/scans/{kind}/{runId}/state once on terminal transition (BUILD-SPEC 4.4.7)
      // to enrich card Cancelled/Interrupted lines with stop actor, reason, and startedBy.
      const kind = TOOL_NAMES[scan.toolKey]?.kind || null;
      const runId = scan.runId && scan.runId !== 'current' ? scan.runId : null;
      if (kind && runId && typeof fetch === 'function') {
        const fetchKey = `${kind}:${runId}:${to}`;
        if (!fetchedStateKeysRef.current.has(fetchKey)) {
          fetchedStateKeysRef.current.add(fetchKey);
          Promise.resolve(
            fetch(`/api/scans/${encodeURIComponent(kind)}/${encodeURIComponent(runId)}/state`)
          )
            .then((res) => (res && res.ok ? res.json() : null))
            .then((data) => {
              const item = data?.item;
              if (!item) return;
              store.enrichRunMeta(scan.toolKey, runId, {
                stop: mapServerStop(item.stop, item.result),
                startedBy: item.started_by || null,
                resultCount: typeof item.result?.count === 'number' ? item.result.count : undefined,
                resultNoun: item.result?.noun || undefined,
              });
            })
            .catch(() => {
              // Optional enrichment; never fail UI when endpoint is absent or unreachable.
            });
        }
      }

      // 1. Screen reader announcements (never coalesced for failures; polite for completed/partial/cancelled/interrupted)
      if (to === 'completed') {
        const summary = record.resultSummary
          ? `${label} finished: ${record.resultSummary}`
          : `${label} finished`;
        setPoliteText(summary);
      } else if (to === 'partial') {
        const reason = record.partialReason || 'Partial data returned.';
        setPoliteText(`${partialTitle(label, record.statusLabel)}: ${reason}`);
      } else if (to === 'failed') {
        const msg = record.error?.summary || `${label} stopped with an error.`;
        setAlertText(`${label} failed: ${msg}`);
      } else if (to === 'cancelled') {
        setPoliteText(`${label} cancelled`);
      } else if (to === 'interrupted') {
        setPoliteText(`${label} was interrupted`);
      }

      // 2. Toasts (BUILD-SPEC 1.14.5, 2.11.8, 2.13)
      // Always pass silent: true so ToastProvider does not double-announce what ScanAnnouncer read.
      if (to === 'cancelled') {
        return;
      }

      if (to === 'failed') {
        const action = onNavigateSection && scan.sectionKey && sectionTitle
          ? { label: `Open ${sectionTitle}`, onClick: () => onNavigateSection(scan.sectionKey) }
          : null;
        showToast({
          id: `finish:${scan.toolKey}:${record.runId}`,
          variant: 'danger',
          silent: true,
          title: `${label} failed`,
          message: record.error?.summary || `${label} stopped with an error.`,
          action,
        });
        // Track failure count inside batch if a coalesced batch exists
        if (batchId && batchStateRef.current.has(batchId)) {
          const entry = batchStateRef.current.get(batchId);
          entry.allRecords.push(record);
        }
        return;
      }

      if (to === 'interrupted') {
        const action = onNavigateSection && scan.sectionKey && sectionTitle
          ? { label: `Open ${sectionTitle}`, onClick: () => onNavigateSection(scan.sectionKey) }
          : null;
        showToast({
          id: `finish:${scan.toolKey}:${record.runId}`,
          variant: 'warning',
          duration: FAILURE_DURATION,
          silent: true,
          title: `${label} was interrupted`,
          message: 'The framework restarted while it ran.',
          action,
        });
        return;
      }

      if (to === 'completed' || to === 'partial') {
        const toastId = `finish:${scan.toolKey}:${record.runId}`;
        const batchToastId = `finish-batch:${batchId}`;

        // Check /asset-changes for asset-producing lessons so fresh finds get the dedicated pop-up
        // (always, even when the card is on screen) and update Activity / rail badges.
        const secId = sectionIdFromKey(scan.sectionKey);
        const canHaveFreshChanges =
          Boolean(scan.targetId && scan.targetId !== '*') &&
          Boolean(secId) &&
          (ASSET_CHANGE_SECTIONS.has(secId) || String(scan.sectionKey || '').startsWith('custom/'));

        if (canHaveFreshChanges && typeof fetch === 'function') {
          Promise.resolve(
            fetch(
              `/api/scopetarget/${encodeURIComponent(scan.targetId)}/asset-changes?section=${encodeURIComponent(secId)}`
            )
          )
            .then((res) => (res && res.ok ? res.json() : null))
            .then((data) => {
              if (!data || !data.kind) return;
              const stepHit = matchStepFreshCounts(data.steps, scan.sectionKey, scan.toolKey);
              const stepNew = Number(stepHit?.new) || 0;
              const stepBack = Number(stepHit?.back) || 0;
              const lessonTotal = (Number(data.new) || 0) + (Number(data.back) || 0);

              onFreshFindsRef.current?.({
                targetId: scan.targetId,
                sectionId: secId,
                kind: data.kind,
                toolKey: scan.toolKey,
                toolLabel: label,
                runId: record.runId,
                newCount: stepNew,
                backCount: stepBack,
                totalLessonNew: lessonTotal,
              });

              if (stepNew + stepBack <= 0) return;

              dismissToast(toastId);
              dismissToast(batchToastId);

              const toolKeyLower = String(scan.toolKey || '').toLowerCase();
              const allFreshItems = Array.isArray(data.items) ? data.items : [];
              const matchingItems = allFreshItems.filter((it) => {
                if (!Array.isArray(it.found_by) || it.found_by.length === 0) return true;
                return it.found_by.some((src) => {
                  const s = String(src || '').toLowerCase().replace(/_/g, '-');
                  return s === toolKeyLower || s === `own:${toolKeyLower}` || s.includes(toolKeyLower);
                });
              });
              const chosenItems = matchingItems.length > 0 ? matchingItems : allFreshItems;

              setFreshPopup((prev) => {
                const sameBucket =
                  prev && prev.targetId === scan.targetId && prev.kind === data.kind;
                const tools = sameBucket ? [...prev.tools] : [];
                if (!tools.includes(label)) tools.push(label);

                const itemsByKey = new Map(sameBucket ? prev.itemsByKey : []);
                for (const it of chosenItems) {
                  if (it?.item && !itemsByKey.has(it.item)) {
                    itemsByKey.set(it.item, {
                      item: it.item,
                      label: it.label || it.item,
                      tag: it.tag || 'new',
                    });
                  }
                }

                // Keep exact real counts from the server even when items list is capped at 200.
                let nextNew = 0;
                let nextBack = 0;
                for (const entry of itemsByKey.values()) {
                  if (entry.tag === 'back') nextBack += 1;
                  else nextNew += 1;
                }
                const newCount = Math.max(nextNew, sameBucket ? prev.newCount : 0, stepNew);
                const backCount = Math.max(nextBack, sameBucket ? prev.backCount : 0, stepBack);
                const nextPopup = {
                  targetId: scan.targetId,
                  kind: data.kind,
                  tools,
                  itemsByKey,
                  newCount,
                  backCount,
                  merged: data.merged !== false,
                  sectionKey: scan.sectionKey || '',
                };

                if (!freshAnnouncedRef.current) {
                  freshAnnouncedRef.current = true;
                  const title = formatFreshCountTitle(data.kind, newCount, backCount);
                  setPoliteText(`${title}. ${formatToolFinishLine(tools)}.`);
                }
                return nextPopup;
              });
            })
            .catch(() => {
              // Optional fresh-finds check; never fail UI when endpoint is unavailable.
            });
        }

        let entry = batchStateRef.current.get(batchId);
        if (!entry) {
          entry = {
            shownIds: [],
            records: [],
            allRecords: [],
            anyOffScreen: false,
            coalesced: false,
          };
          batchStateRef.current.set(batchId, entry);
        }
        entry.records.push(record);
        entry.allRecords.push(record);
        if (!visible) entry.anyOffScreen = true;

        // If 3 or more completions/partials land in the same 10s batch, coalesce into one toast
        if (entry.records.length >= 3) {
          if (!entry.coalesced) {
            entry.coalesced = true;
            entry.shownIds.forEach((tid) => dismissToast(tid));
            entry.shownIds = [];
          }
          if (!entry.anyOffScreen) return;
          const totalCount = entry.allRecords.length;
          const completedCount = entry.allRecords.filter((r) => r.status === 'completed').length;
          const partialCount = entry.allRecords.filter((r) => r.status === 'partial').length;
          const failedCount = entry.allRecords.filter((r) => r.status === 'failed').length;
          const allCompleted = completedCount === totalCount;
          const where = summarizeBatchLocations(entry.allRecords);

          let message;
          if (allCompleted) {
            message = `All completed on ${where}: ${formatNamesList(entry.allRecords)}.`;
          } else {
            const parts = [];
            if (completedCount > 0) parts.push(`${completedCount} completed`);
            if (partialCount > 0) parts.push(`${partialCount} finished with partial data`);
            if (failedCount > 0) parts.push(`${failedCount} failed`);
            message = `${where}: ${parts.join(', ')}.`;
          }

          showToast({
            id: batchToastId,
            variant: allCompleted ? 'success' : 'warning',
            duration: 4000,
            silent: true,
            title: `${totalCount} scans finished`,
            message,
            action: onOpenActivity
              ? { label: 'Show in Activity', onClick: () => onOpenActivity({ scrollToFinished: true }) }
              : null,
          });
          return;
        }

        // Single completed / partial toast (only when card is not visible on screen)
        if (visible) return;

        entry.shownIds.push(toastId);

        if (to === 'completed') {
          const title = record.resultSummary
            ? `${label} finished: ${record.resultSummary}`
            : `${label} finished`;
          const msgParts = [];
          if (record.targetLabel) msgParts.push(record.targetLabel);
          if (typeof record.newCount === 'number' && record.newCount > 0) {
            msgParts.push(`${formatCount(record.newCount)} new`);
          }
          const message = msgParts.length > 0 ? msgParts.join(' \u00b7 ') : 'Completed.';
          const action = scan.openResults
            ? {
                label: 'Open results',
                onClick: () => {
                  if (onNavigateSection && scan.sectionKey) onNavigateSection(scan.sectionKey);
                  scan.openResults();
                },
              }
            : (onNavigateSection && scan.sectionKey && sectionTitle
              ? { label: `Open ${sectionTitle}`, onClick: () => onNavigateSection(scan.sectionKey) }
              : null);

          showToast({
            id: toastId,
            variant: 'success',
            duration: 4000,
            silent: true,
            title,
            message,
            action,
          });
        } else {
          const action = onNavigateSection && scan.sectionKey && sectionTitle
            ? { label: `Open ${sectionTitle}`, onClick: () => onNavigateSection(scan.sectionKey) }
            : null;
          showToast({
            id: toastId,
            variant: 'warning',
            duration: 4000,
            silent: true,
            title: partialTitle(label, record.statusLabel),
            message: record.partialReason || 'Part of the scan failed.',
            action,
          });
        }
      }
    });
  }, [store, onNavigateSection, onOpenActivity]);

  const popupList = freshPopup ? [...freshPopup.itemsByKey.values()] : [];
  const popupShown = popupList.slice(0, 3);
  const popupTotal = freshPopup ? freshPopup.newCount + freshPopup.backCount : 0;
  const popupMore = Math.max(0, popupTotal - popupShown.length);
  // What isn't consolidated yet isn't in the list yet. The lesson shows it.
  const popupToLesson = Boolean(
    freshPopup && !freshPopup.merged && freshPopup.sectionKey && onNavigateSection
  );
  const popupTitle = freshPopup
    ? formatFreshCountTitle(freshPopup.kind, freshPopup.newCount, freshPopup.backCount)
    : '';

  return (
    <>
      {freshPopup && (
        <aside
          className="af-fresh-popup"
          aria-label="New items found"
          data-testid="fresh-finds-popup"
        >
          <div className="af-fresh-popup-head">
            <div>
              <strong className="af-fresh-popup-title">{popupTitle}</strong>
              <span className="af-fresh-popup-by">{formatToolFinishLine(freshPopup.tools)}</span>
            </div>
            <button
              type="button"
              className="af-fresh-popup-close"
              aria-label="Close new finds notification"
              onClick={dismissFreshPopup}
            >
              <i className="bi bi-x-lg" aria-hidden="true" />
            </button>
          </div>
          {popupShown.length > 0 && (
            <div className="af-fresh-popup-names">
              {popupShown.map((it) => (
                <span key={it.item}>{it.label || it.item}</span>
              ))}
              {popupMore > 0 && (
                <span className="af-fresh-popup-more">{`and ${formatCount(popupMore)} more`}</span>
              )}
            </div>
          )}
          <button
            type="button"
            className="af-fresh-popup-link"
            onClick={() => {
              const { kind: k, sectionKey } = freshPopup;
              dismissFreshPopup();
              if (popupToLesson) onNavigateSectionRef.current?.(sectionKey);
              else onOpenAssetListRef.current?.({ kind: k, view: 'new' });
            }}
          >
            {popupToLesson ? 'Show in the lesson' : 'Show in the list'}
          </button>
        </aside>
      )}
      <div className="visually-hidden" aria-live="polite" aria-atomic="true" data-testid="scan-announcer-polite">
        {politeText}
      </div>
      <div className="visually-hidden" role="alert" aria-atomic="true" data-testid="scan-announcer-alert">
        {alertText}
      </div>
    </>
  );
}

/**
 * Provides the workspace scan store and mounts ScanAnnouncer (BUILD-SPEC 2.11.2).
 */
export default function ScanStateProvider({
  store,
  targetId = null,
  targetLabel = '',
  targetType = '',
  sectionLabelFor = defaultSectionLabelFor,
  autoScanMeta = null,
  cancelCallbacks = null,
  onNavigateSection = null,
  onOpenActivity = null,
  onOpenAssetList = null,
  onFreshFinds = null,
  children,
}) {
  if (store) {
    store.setTargetContext({ targetId, label: targetLabel, type: targetType });
    store.setSectionLabelFor(sectionLabelFor);
    if (cancelCallbacks) store.setCancelCallbacks(cancelCallbacks);
  }

  // The start helpers report a refusal with a message only. The card has to keep the reason.
  useEffect(() => {
    if (!store) return undefined;
    return onScanStartError((toolKey, error, forTargetId) => {
      if (!forTargetId || forTargetId === store.getTargetId()) {
        store.setStartError(toolKey, explainStartError(toolKey, error));
      }
    });
  }, [store]);

  useEffect(() => {
    if (store && autoScanMeta) {
      store.setAutoScanMeta(autoScanMeta);
    }
  }, [store, autoScanMeta]);

  return (
    <ScanStoreContext.Provider value={store}>
      {children}
      <ScanAnnouncer
        store={store}
        onNavigateSection={onNavigateSection}
        onOpenActivity={onOpenActivity}
        onOpenAssetList={onOpenAssetList}
        onFreshFinds={onFreshFinds}
      />
    </ScanStoreContext.Provider>
  );
}
