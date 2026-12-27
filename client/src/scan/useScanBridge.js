import { useEffect, useRef } from 'react';

function snapshotSignature(snap) {
  if (!snap) return '';
  return [
    snap.targetId || '',
    snap.sectionKey || '',
    snap.status || '',
    snap.rawStatus || '',
    snap.runId || '',
    snap.batchRunId || '',
    snap.startedAt || '',
    snap.finishedAt || '',
    snap.durationMs || '',
    snap.progress ? `${snap.progress.done}/${snap.progress.total}/${snap.progress.noun}` : '',
    snap.phase || '',
    snap.currentItem || '',
    snap.newCount ?? '',
    snap.resultCount ?? '',
    snap.runCount ?? '',
    snap.hasEverRun ? '1' : '0',
    snap.error ? `${snap.error.summary}|${snap.error.detail}` : '',
    snap.partialReason || '',
    snap.statusLabel || '',
    snap.unrecognized || '',
  ].join('|');
}

/**
 * Bridge App.js scan state into the single workspace scanStore (BUILD-SPEC 2.11.2, 2.11.4).
 * Compares a cheap signature per toolKey and publishes only changed snapshots.
 */
export function useScanBridge(store, sources, targetId) {
  const prevTargetRef = useRef(targetId);
  const sigsRef = useRef(new Map());

  useEffect(() => {
    if (!store) return;

    if (prevTargetRef.current !== targetId) {
      prevTargetRef.current = targetId;
      // Clear signatures for non-global keys before resetting the store
      for (const [k, sig] of sigsRef.current.entries()) {
        if (!sig.startsWith('*|')) {
          sigsRef.current.delete(k);
        }
      }
      store.reset(targetId || null);
    }

    if (!sources) return;
    for (const [toolKey, snapshot] of Object.entries(sources)) {
      const sig = snapshotSignature(snapshot);
      if (sigsRef.current.get(toolKey) !== sig) {
        sigsRef.current.set(toolKey, sig);
        store.publish(toolKey, snapshot);
      }
    }
  });
}

export default useScanBridge;
