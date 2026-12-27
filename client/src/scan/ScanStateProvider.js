import React, { createContext, useContext, useEffect, useRef, useState } from 'react';
import { FAILURE_DURATION, showToast, dismissToast } from '../components/ui/ToastProvider';
import { TOOL_NAMES, defaultSectionLabelFor } from '../data/toolNames';
import { mapServerStop } from './activityMapper';
import { partialTitle } from './unprovenRun';
import { explainStartError } from './scanErrors';
import { onScanStartError } from '../utils/apiClient';
import { formatCount } from '../utils/formatters';

const ScanStoreContext = createContext(null);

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

function ScanAnnouncer({ store, onNavigateSection, onOpenActivity }) {
  const [politeText, setPoliteText] = useState('');
  const [alertText, setAlertText] = useState('');
  const batchStateRef = useRef(new Map());
  const fetchedStateKeysRef = useRef(new Set());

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
            id: `finish-batch:${batchId}`,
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

        const toastId = `finish:${scan.toolKey}:${record.runId}`;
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

  return (
    <>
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
      />
    </ScanStoreContext.Provider>
  );
}
