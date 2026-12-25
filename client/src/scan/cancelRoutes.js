import { ATTACK_TOOL_SECTIONS } from '../data/attackTools';
import { TOOL_NAMES, toolName, cancelDiscards } from '../data/toolNames';
import { formatCount } from '../utils/formatters';

const DISCOVERY_CANCEL_KEYS = [
  'amass',
  'sublist3r',
  'assetfinder',
  'gau',
  'ctl',
  'subfinder',
  'httpx',
  'shuffledns',
  'shufflednscustom',
  'cewl',
  'gospider',
  'subdomainizer',
];

/**
 * Existing cancel routes wired in Area 1b (BUILD-SPEC 2.12).
 * Every other scan kind stays absent until PR 5c wires the generic cancel route for all kinds.
 */
export const CANCEL_ROUTES = {
  ...Object.fromEntries(
    DISCOVERY_CANCEL_KEYS.map((key) => [
      key,
      (snapshot) => {
        if (!snapshot?.runId) return null;
        return {
          url: `/api/scans/${encodeURIComponent(key)}/${encodeURIComponent(snapshot.runId)}/cancel`,
          method: 'POST',
        };
      },
    ])
  ),
  metadata: (snapshot) => {
    if (!snapshot?.runId) return null;
    return {
      url: `/api/metadata/${encodeURIComponent(snapshot.runId)}/cancel`,
      method: 'POST',
    };
  },
  'waf-probe': (snapshot) => {
    if (!snapshot?.runId) return null;
    return {
      url: `/api/waf-probe/abort/${encodeURIComponent(snapshot.runId)}`,
      method: 'POST',
    };
  },
  ffuf: (snapshot) => {
    if (!snapshot?.runId) return null;
    return {
      url: `/api/fuzz/runs/${encodeURIComponent(snapshot.runId)}/cancel`,
      method: 'POST',
    };
  },
  'flow-detection': (_snapshot, { targetId } = {}) => {
    if (!targetId) return null;
    return {
      url: `/api/flow-detection/${encodeURIComponent(targetId)}/cancel`,
      method: 'POST',
    };
  },
  'endpoint-scan': (snapshot, { targetId } = {}) => {
    if (!targetId || !snapshot?.runId) return null;
    return {
      url: `/api/endpoint-scan/${encodeURIComponent(targetId)}/cancel/${encodeURIComponent(snapshot.runId)}`,
      method: 'POST',
    };
  },
  'reflection-probe': (_snapshot, { targetId } = {}) => {
    if (!targetId) return null;
    return {
      url: `/api/attack-vectors/${encodeURIComponent(targetId)}/reflection-probe/cancel`,
      method: 'POST',
    };
  },
  triage: (_snapshot, { targetId } = {}) => {
    if (!targetId) return null;
    return {
      url: `/api/triage/${encodeURIComponent(targetId)}/run/cancel`,
      method: 'POST',
    };
  },
  'auto-scan': (_snapshot, { targetId } = {}) => {
    if (!targetId) return null;
    return {
      url: `/api/api/auto-scan-state/${encodeURIComponent(targetId)}`,
      method: 'POST',
      body: { is_paused: false, is_cancelled: true },
    };
  },
  wildfire: () => ({ custom: 'wildfire' }),
  slowburn: () => ({ custom: 'slowburn' }),
  ...Object.fromEntries(
    ATTACK_TOOL_SECTIONS.flatMap((section) =>
      section.tools.map((tool) => [
        tool.key,
        (_snapshot, { targetId } = {}) => {
          if (!targetId) return null;
          return {
            url: `/api/${encodeURIComponent(section.key)}/${encodeURIComponent(targetId)}/${encodeURIComponent(tool.key)}/cancel`,
            method: 'POST',
          };
        },
      ])
    )
  ),
};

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
      parts.push(`${formatCount(ctx.subdomainsCount)} subdomains`);
    }
    if (typeof ctx.liveWebServersCount === 'number' && ctx.liveWebServersCount > 0) {
      parts.push(`${formatCount(ctx.liveWebServersCount)} live web servers`);
    }
    const keptLine = parts.length > 0
      ? `The ${parts.join(' and ')} found so far are kept.`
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
      ? ` and targets ${done + 1} to ${total} are not scanned.`
      : '.';
    return {
      title: 'Cancel Wildfire?',
      body: `Wildfire stops. The Auto scan on ${currentTarget} stops after its current step,${remainingText} Results found so far are kept.`,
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
      ? `The ${formatCount(foundCount)} ${noun} found so far are kept.`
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
