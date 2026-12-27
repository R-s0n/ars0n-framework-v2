import { TOOL_NAMES, toolName, cancelDiscards } from '../data/toolNames';
import { countOf } from '../utils/formatters';

/**
 * Unified cancel route table for every runnable scan kind (BUILD-SPEC 5.8.3, 4.2.4, 4.4.6).
 * Every server scan kind uses POST /api/scans/{kind}/{run_id}/cancel with no legacy per-tool routes.
 * Endpoint consolidation is database-only (kind: null) and intentionally has no Cancel.
 */
function buildUnifiedCancelRoutes() {
  const routes = {};
  for (const [toolKey, entry] of Object.entries(TOOL_NAMES)) {
    if (!entry?.kind || entry.kind === 'endpoint_consolidation') continue;
    const kind = entry.kind;
    routes[toolKey] = (snapshot) => {
      if (!snapshot?.runId || snapshot.runId === 'current') return null; // the server's id is not known yet
      return {
        url: `/api/scans/${encodeURIComponent(kind)}/${encodeURIComponent(snapshot.runId)}/cancel`,
        method: 'POST',
      };
    };
  }
  const cancelProbe = routes['waf-probe'];
  routes['waf-probe'] = (snapshot) =>
    snapshot?.batchRunId
      ? {
          url: `/api/scans/waf_probe_run/${encodeURIComponent(snapshot.batchRunId)}/cancel`,
          method: 'POST',
        }
      : cancelProbe(snapshot);
  routes.wildfire = () => ({ custom: 'wildfire' });
  routes.slowburn = () => ({ custom: 'slowburn' });
  return Object.freeze(routes);
}

export const CANCEL_ROUTES = buildUnifiedCancelRoutes();

export function hasCancelRoute(toolKey) {
  return Boolean(toolKey && Object.prototype.hasOwnProperty.call(CANCEL_ROUTES, toolKey));
}

export function shouldConfirmCancel(scan, now = Date.now()) {
  if (!scan) return false;
  if (
    scan.toolKey === 'auto-scan' ||
    scan.toolKey === 'wildfire' ||
    scan.toolKey === 'slowburn' ||
    scan.partOfAutoScan
  ) {
    return true;
  }
  if (scan.startedAt && now - scan.startedAt > 60000) {
    return true;
  }
  return false;
}

/**
 * Build cancel InlineConfirm copy strictly following BUILD-SPEC 3.7.3.
 */
export function buildCancelConfirm(scan, ctx = {}) {
  const toolKey = scan?.toolKey || '';
  const name = toolName(toolKey);
  const record = TOOL_NAMES[toolKey];
  const stops = record?.cancel?.stops || 'now';
  const discards = cancelDiscards(toolKey);

  if (toolKey === 'auto-scan') {
    const stepLabel = ctx.stepLabel || scan?.phase || 'the current step';
    const parts = [];
    if (typeof ctx.subdomainsCount === 'number' && ctx.subdomainsCount > 0) {
      parts.push(countOf(ctx.subdomainsCount, 'subdomains'));
    }
    if (typeof ctx.liveWebServersCount === 'number' && ctx.liveWebServersCount > 0) {
      parts.push(countOf(ctx.liveWebServersCount, 'live web servers'));
    }
    const keptLine = parts.length > 0
      ? `The ${parts.join(' and ')} found so far ${parts.length === 1 && parts[0].startsWith('1 ') ? 'is' : 'are'} kept.`
      : 'Results found so far are kept.';
    const prefix = ctx.outsideTargetView && ctx.scopeTargetLabel
      ? `${ctx.scopeTargetLabel}: `
      : '';
    return {
      title: 'Cancel Auto scan?',
      body: `${prefix}Auto scan stops after the current step, ${stepLabel}. ${keptLine} The remaining steps don't run.`,
      confirmLabel: 'Cancel Auto scan',
      cancelLabel: 'Keep running',
      tone: 'danger',
    };
  }

  if (toolKey === 'wildfire') {
    const currentTarget = ctx.currentTarget || scan?.currentItem || 'the current target';
    const done = scan?.progress?.done || 1;
    const total = scan?.progress?.total || done;
    const remainingText = total > done
      ? `, and targets ${done + 1} to ${total} are not scanned.`
      : '.';
    return {
      title: 'Cancel Wildfire?',
      body: `Wildfire stops. The Auto scan on ${currentTarget} stops after its current step${remainingText} Results found so far are kept.`,
      confirmLabel: 'Cancel Wildfire',
      cancelLabel: 'Keep running',
      tone: 'danger',
    };
  }

  if (toolKey === 'slowburn') {
    const currentTarget = ctx.currentTarget || scan?.currentItem || 'the current target';
    return {
      title: 'Cancel Slowburn?',
      body: `Slowburn stops. The Auto scan on ${currentTarget} stops after its current step, and no more programs are scanned. Results found so far are kept.`,
      confirmLabel: 'Cancel Slowburn',
      cancelLabel: 'Keep running',
      tone: 'danger',
    };
  }

  const foundCount = typeof scan?.progress?.found === 'number' && scan.progress.found > 0
    ? scan.progress.found
    : null;
  const noun = scan?.resultNoun || 'results';
  const resultsSentence = discards
    ? 'It saves results only when it finishes, so results from this run will be discarded. Earlier runs stay.'
    : foundCount !== null
      ? `The ${countOf(foundCount, noun)} found so far ${foundCount === 1 ? 'is' : 'are'} kept.`
      : 'Results found so far are kept.';

  if (scan?.partOfAutoScan) {
    return {
      title: 'Cancel this step?',
      body: `${name} stops now. ${resultsSentence} Auto scan goes on with the next step.`,
      confirmLabel: 'Cancel step',
      cancelLabel: 'Keep running',
      tone: 'danger',
    };
  }

  return {
    title: `Cancel ${name}?`,
    body: `${name} stops ${stops}. ${resultsSentence}`,
    confirmLabel: `Cancel ${name}`,
    cancelLabel: 'Keep running',
    tone: 'danger',
  };
}

export default CANCEL_ROUTES;
