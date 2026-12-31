import { useEffect, useState, useSyncExternalStore } from 'react';
import { useScanStoreContext } from '../../scan/ScanStateProvider';
import { progressOf, wildcardCandidatesKey } from '../sections/metricHelpers';
import { changeSections, keyMetricItems, runningFeeds, shownMetrics } from './keyMetrics';

const NO_ITEMS = [];
const noopSubscribe = () => () => {};

async function ask(url, signal) {
  try {
    const res = await fetch(url, { signal });
    return res.ok ? await res.json() : null;
  } catch {
    return null;
  }
}

/**
 * The JSON answer of each url, asked for once per `signal`. The old answer stays until the new one is there. An
 * answer that arrives after the urls or the signal changed is dropped, and a failed request leaves null.
 */
function useAnswers(urls, signal) {
  const [answers, setAnswers] = useState({});
  const list = urls.join('\n');

  useEffect(() => {
    if (!list) return undefined;
    const asked = list.split('\n');
    const controller = new AbortController();
    for (const url of asked) {
      ask(url, controller.signal).then((data) => {
        if (controller.signal.aborted) return;
        setAnswers((prev) => ({
          ...Object.fromEntries(asked.filter((u) => u in prev).map((u) => [u, prev[u]])),
          [url]: data,
        }));
      });
    }
    return () => controller.abort();
  }, [list, signal]);

  return answers;
}

/**
 * The numbers of the open target for KeyMetricsBar, on every lesson: [] when disabled or without a number.
 */
export default function useKeyMetrics(ws, workflowDef, sectionId, { enabled = true } = {}) {
  const store = useScanStoreContext();
  useSyncExternalStore(
    store ? store.subscribe : noopSubscribe,
    () => (store ? store.getVersion() : 0),
    () => 0
  );

  const targetId = enabled && workflowDef ? ws?.activeTarget?.id : null;
  const shown = targetId ? shownMetrics(workflowDef) : NO_ITEMS;
  const progress = progressOf(ws);
  // The first answer of the progress would ask for everything a second time.
  const ready = Boolean(targetId && (progress || ws.targetProgressState?.error));
  const api = `/api/scopetarget/${encodeURIComponent(targetId || '')}`;

  const changesUrl = (section) => `${api}/asset-changes?section=${encodeURIComponent(section)}`;
  const sections = ready ? changeSections(shown) : NO_ITEMS;
  const changes = useAnswers(
    sections.map(changesUrl),
    [
      ws?.assetRefreshKey || 0,
      progress?.percent ?? '',
      // A run that ends can find nothing new, which only shows here.
      ...(ready ? shown.filter(({ metric }) => metric.changes).map(({ metric }) => runningFeeds(metric, ws, store)) : []),
    ].join('|')
  );

  const candidatesUrl = `${api}/wildcard-candidates`;
  const asksWhose = ready && Boolean(ws.mostRecentInvestigateScan) && shown.some(({ metric }) => metric.kind === 'root-domains');
  const candidates = useAnswers(asksWhose ? [candidatesUrl] : NO_ITEMS, wildcardCandidatesKey(ws || {}));

  if (!targetId) return NO_ITEMS;
  return keyMetricItems({
    workflow: workflowDef,
    sectionId,
    ws,
    store,
    changes: Object.fromEntries(sections.map((section) => [section, changes[changesUrl(section)]])),
    candidates: asksWhose ? candidates[candidatesUrl] : null,
  });
}
