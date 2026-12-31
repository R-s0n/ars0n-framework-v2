import React, { useMemo, useState } from 'react';
import AppModal from './AppModal';
import Button from './Button';
import SegmentedControl from './SegmentedControl';
import StatusPill from './StatusPill';
import MetricGrid from './MetricGrid';
import { SeveritySummary } from './SeverityBadge';
import StepList from './StepList';
import RunStrip from './RunStrip';
import ActionBar, { busyLabelFor } from './ActionBar';
import InlineConfirm from './InlineConfirm';
import OverflowMenu from './OverflowMenu';
import { ProgressRing } from './ProgressPrimitives';
import { TOOL_NAMES } from '../../data/toolNames';
import { WORKFLOW_CARDS } from '../../data/workflowCards';
import { getStepText } from '../../data/lessonText';
import { useCardVisibility, useElapsed, useScanActions } from '../../scan/useScanState';
import { useToolPreferences } from '../../scan/useToolPreferences';
import { useAuth } from '../../contexts/AuthContext';
import { useOptionalHelpPanel } from '../../contexts/HelpPanelContext';
import { useLessonStepContext } from '../../contexts/LessonStepContext';
import { formatCount, formatElapsedClock, normalizeScanStatus } from '../../utils/formatters';
import {
  formatFreshDate,
  formatFreshStepBadge,
  isAtLeast24HoursAgo,
} from '../../utils/freshDates';

const PLACEMENT_BY_ID = new Map(WORKFLOW_CARDS.map((p) => [p.id, p]));

const CODE_HOSTS = /(^|\.)(github\.com|gitlab\.com|bitbucket\.org|codeberg\.org)$/i;

export function isCodeHostUrl(url) {
  if (!url) return false;
  try {
    const parsed = new URL(url);
    return CODE_HOSTS.test(parsed.hostname);
  } catch {
    return false;
  }
}

export function upstreamLinkLabel(name, url, forMenu = false) {
  const kind = isCodeHostUrl(url) ? 'repository' : 'website';
  if (forMenu) return `Open tool ${kind}`;
  return `Open ${name} ${kind}`;
}

const PROVIDER_DISPLAY = {
  securitytrails: 'SecurityTrails',
  github: 'GitHub',
  shodan: 'Shodan',
  censys: 'Censys',
  openai: 'OpenAI',
  anthropic: 'Anthropic',
  gemini: 'Gemini',
  hackerone: 'HackerOne',
};

/**
 * Closed requirement + trust tag computation (BUILD-SPEC 2.4.9, R5, R13).
 * At most two tags: one requirement tag and one trust tag. Never `Optional`, `Core`, or `Community`.
 */
export function computeToolTags({ toolRecord = null, unmetRequirements = [], provenance = 'core' } = {}) {
  const tags = [];
  const reqs = Array.isArray(toolRecord?.requires) ? toolRecord.requires : [];
  const unmet = Array.isArray(unmetRequirements) ? unmetRequirements : [];

  const hasPaidPlan = reqs.some((r) => r && r.paidPlan);
  const hasUnmetKey = (k) => unmet.some((r) => r && Object.prototype.hasOwnProperty.call(r, k));

  if (hasPaidPlan) {
    tags.push('Paid');
  } else if (hasUnmetKey('apiKey')) {
    tags.push('API key');
  } else if (hasUnmetKey('extension')) {
    tags.push('Extension');
  } else if (hasUnmetKey('burp')) {
    tags.push('Burp');
  } else if (hasUnmetKey('oob')) {
    tags.push('OOB');
  } else if (hasUnmetKey('aiKey')) {
    tags.push('AI key');
  }

  const stage = toolRecord?.stage || 'stable';
  if (provenance === 'local') {
    tags.push('Local');
  } else if (stage === 'deprecated') {
    tags.push('Deprecated');
  } else if (stage === 'experimental') {
    tags.push('Experimental');
  }

  return tags;
}

/**
 * Generate Can't run yet sentence from an unmet requirement (BUILD-SPEC 2.4.9).
 */
export function buildRequirementDisabledReason(req, handlers = {}) {
  if (!req || typeof req !== 'object') return null;
  if (req.apiKey || req.paidPlan) {
    const provider = req.apiKey || req.paidPlan;
    const providerLabel = PROVIDER_DISPLAY[provider] || provider;
    return {
      text: `Needs a ${providerLabel} API key${req.paidPlan ? ' from a paid plan' : ''}.${handlers.askAdmin ? ' Ask an admin to add one.' : ''}`,
      link: handlers.onAddKey ? { label: 'Add key', onClick: () => handlers.onAddKey(provider) } : undefined,
      setup: true,
    };
  }
  if (req.extension) {
    return {
      text: 'Needs the browser extension.',
      link: handlers.onSetupExtension ? { label: 'Set up extension', onClick: handlers.onSetupExtension } : undefined,
      setup: true,
    };
  }
  if (req.burp) {
    return {
      text: 'Needs Burp Suite connected.',
      link: handlers.onSetupIntegration ? { label: 'Set up', onClick: () => handlers.onSetupIntegration('burp') } : undefined,
      setup: true,
    };
  }
  if (req.oob) {
    return {
      text: 'Needs an out-of-band server.',
      link: handlers.onSetupIntegration ? { label: 'Set up', onClick: () => handlers.onSetupIntegration('oob') } : undefined,
      setup: true,
    };
  }
  if (req.aiKey) {
    return {
      text: 'Needs an AI provider key.',
      link: handlers.onAddKey ? { label: 'Add key', onClick: () => handlers.onAddKey('ai') } : undefined,
      setup: true,
    };
  }
  return null;
}

export function TurnOffConfirmDialog({
  open,
  toolName,
  isAdmin = false,
  onConfirm,
  onCancel,
}) {
  const [scope, setScope] = useState('target');
  const [busy, setBusy] = useState(false);

  if (!open) return null;

  const handleConfirm = async () => {
    setBusy(true);
    try {
      await onConfirm?.(isAdmin ? scope : 'target');
    } finally {
      setBusy(false);
    }
  };

  return (
    <AppModal
      show={open}
      onHide={() => {
        if (!busy) onCancel?.();
      }}
      title={`Turn off ${toolName}?`}
      size="sm"
      footer={
        <div className="d-flex align-items-center gap-2">
          <Button
            tier="primary"
            size="md"
            busy={busy}
            busyLabel="Turning off…"
            onClick={handleConfirm}
          >
            Turn off
          </Button>
          <Button tier="link" size="md" disabled={busy} onClick={onCancel}>
            Cancel
          </Button>
        </div>
      }
    >
      <p className="mb-0">
        Its card moves to the end of this section and Auto scan skips it. Results and History stay.
      </p>
      {isAdmin && (
        <div className="af-turnoff-scope">
          <SegmentedControl
            label="Turn off scope"
            value={scope}
            onChange={setScope}
            options={[
              { value: 'target', label: 'For this target' },
              { value: 'everywhere', label: 'For every target' },
            ]}
          />
        </div>
      )}
    </AppModal>
  );
}

/**
 * Fixed-frame workflow card driven by Tool and Placement records (BUILD-SPEC 2.4).
 * Keeps back-compat with legacy props (title, titleHref, description, status, statusTone,
 * running, metrics, JSX actions) until every caller migrates in Areas 2b-2e.
 */
export default function ToolCard({
  cardKey = null,
  toolKey = null,
  // Shown in place of the tool's own name, for a card that is following another tool's run.
  name = null,
  title = null,
  titleHref = undefined,
  description = null,
  headingLevel = 3,
  kind: kindProp = null,
  span = 'auto',
  scan = null,
  status = null,
  statusTone = null,
  running = false,
  pill = undefined,
  metrics = [],
  metricsVariant = 'card',
  severity = null,
  steps = null,
  stepsVariant = null,
  runStrip = undefined,
  disabledReason = null,
  setup = null,
  turnedOff: turnedOffProp = undefined,
  onTurnOff = null,
  onTurnOn = null,
  canTurnOn: canTurnOnProp = undefined,
  install = null,
  approval = null,
  deprecation = null,
  provenance = 'core',
  actions = null,
  actionMeta = null,
  stale = false,
  loading = false,
  onCancel = null,
  className = '',
  children = null,
}) {
  const placement = cardKey ? PLACEMENT_BY_ID.get(cardKey) : null;
  const effectiveToolKey = toolKey || placement?.tool || null;
  const toolRecord = effectiveToolKey ? TOOL_NAMES[effectiveToolKey] || null : null;
  const kind = kindProp || placement?.kind || 'scan';
  const isFullWidth =
    span === 'full' ||
    kind === 'pipeline' ||
    kind === 'workspace' ||
    kind === 'list';

  const prefs = useToolPreferences();
  const { isAdmin } = useAuth();
  const helpPanel = useOptionalHelpPanel();
  const lessonCtx = useLessonStepContext();
  const [turnOffOpen, setTurnOffOpen] = useState(false);

  const turnedOff =
    turnedOffProp !== undefined
      ? turnedOffProp
      : effectiveToolKey
        ? prefs.isTurnedOff(effectiveToolKey)
        : null;

  const canTurnOn =
    canTurnOnProp !== undefined
      ? canTurnOnProp
      : turnedOff
        ? (typeof onTurnOn === 'function' ? true : prefs.canChange(turnedOff))
        : false;

  const scanActions = useScanActions(effectiveToolKey || null);
  const visibilityRef = useCardVisibility(effectiveToolKey || null);
  const elapsedMs = useElapsed(scan);

  const displayTitle = name || toolRecord?.name || title || placement?.title || '';
  const displayDesc = toolRecord?.oneLine || description || '';
  const upstreamUrl = titleHref !== undefined ? titleHref : (toolRecord?.upstream || null);

  // Metric cap check in development (BUILD-SPEC 2.5)
  if (typeof process !== 'undefined' && process.env?.NODE_ENV !== 'production' && Array.isArray(metrics)) {
    const cap = kind === 'scan' ? 4 : 8;
    if (metrics.length > cap) {
      console.warn(`ToolCard(${cardKey || displayTitle}): ${metrics.length} metrics exceeds cap ${cap} for kind "${kind}".`);
    }
  }

  // Derive status key & live state
  const isLegacyStatusOnly = !scan && status !== null && status !== undefined;
  const effectiveStatus = useMemo(() => {
    if (turnedOff) return 'not_run';
    if (install?.state === 'missing' || install?.state === 'downloading') return 'not_run';
    if (approval) return 'queued';
    if (scan) {
      if (!scan.isLive && scan.queuedBehind) return 'queued';
      return scan.status || 'not_run';
    }
    if (running) return 'running';
    if (isLegacyStatusOnly) return normalizeScanStatus(status).key;
    // Pipeline aggregate from steps
    if (kind === 'pipeline' && Array.isArray(steps) && steps.length > 0) {
      const liveStep = steps.find((s) => s.scan?.isLive);
      if (liveStep) return liveStep.scan.status;
      const finished = steps.filter((s) => s.scan && s.scan.status !== 'not_run');
      if (finished.length > 0) return finished[finished.length - 1].scan.status;
    }
    return 'not_run';
  }, [turnedOff, install, approval, scan, running, isLegacyStatusOnly, status, kind, steps]);

  const isLive =
    effectiveStatus === 'running' ||
    effectiveStatus === 'queued' ||
    effectiveStatus === 'cancelling' ||
    effectiveStatus === 'paused';

  // Computed tags (BUILD-SPEC 2.4.9)
  const unmetRequirements = useMemo(() => {
    if (Array.isArray(setup?.unmet)) return setup.unmet;
    return [];
  }, [setup]);

  const tags = useMemo(
    () => computeToolTags({ toolRecord, unmetRequirements, provenance }),
    [toolRecord, unmetRequirements, provenance]
  );

  // Determine whether StatusPill shows by card kind (BUILD-SPEC 2.4.3)
  const renderPill = () => {
    if (pill === false || loading) return null;
    if (pill && typeof pill === 'object') {
      return (
        <StatusPill
          status={pill.status}
          label={pill.label}
          tone={pill.tone}
          suffix={pill.suffix}
          spinner={pill.spinner}
        />
      );
    }
    if (kind === 'list' || kind === 'utility') return null;
    if (kind === 'manual' && !isLive && !isLegacyStatusOnly) return null;
    if (kind === 'workspace' && !scan && !isLegacyStatusOnly) return null;

    if (isLegacyStatusOnly) {
      return <StatusPill status={status} tone={statusTone} />;
    }

    const suffix =
      effectiveStatus === 'running' && elapsedMs !== null
        ? formatElapsedClock(elapsedMs)
        : undefined;
    const label = effectiveStatus === scan?.status ? scan.statusLabel : null;
    return <StatusPill status={effectiveStatus} label={label} suffix={suffix} />;
  };

  // Build fixedMore items (BUILD-SPEC 2.8.2, D3)
  const fixedMore = useMemo(() => {
    if (kind === 'pipeline') {
      if (effectiveToolKey === 'auto-scan' || toolRecord?.frameworkJob) return [];
      const entries = [];
      const seenUrls = new Set();
      for (const s of steps || []) {
        const rec = s?.toolKey ? TOOL_NAMES[s.toolKey] : null;
        if (rec?.upstream && !seenUrls.has(rec.upstream)) {
          seenUrls.add(rec.upstream);
          const linkKind = isCodeHostUrl(rec.upstream) ? 'repository' : 'website';
          entries.push({
            id: `fixed-upstream-${rec.id || s.toolKey}`,
            group: 'fixed',
            label: `Open ${rec.name} ${linkKind}`,
            href: rec.upstream,
            external: true,
          });
        }
      }
      return entries;
    }

    if (!toolRecord || toolRecord.frameworkJob) return [];

    const entries = [];
    if (upstreamUrl) {
      entries.push({
        id: 'fixed-upstream',
        group: 'fixed',
        label: upstreamLinkLabel(displayTitle, upstreamUrl, true),
        href: upstreamUrl,
        external: true,
      });
    }
    if (!turnedOff) {
      entries.push({
        id: 'fixed-turn-off',
        group: 'fixed',
        label: 'Turn off',
        disabled: isLive,
        disabledReason: isLive ? 'Stop the run first.' : undefined,
        onClick: () => setTurnOffOpen(true),
      });
    }
    return entries;
  }, [kind, effectiveToolKey, toolRecord, steps, upstreamUrl, displayTitle, turnedOff, isLive]);

  // Build ActionBar actions object when structured actions are passed
  const isStructuredActions =
    actions && typeof actions === 'object' && !React.isValidElement(actions);

  const structuredActions = useMemo(() => {
    if (!isStructuredActions) return null;

    let primary = actions.primary ? { ...actions.primary } : null;

    if (install?.state === 'missing') {
      primary = {
        label: 'Download',
        busyLabel: 'Downloading\u2026',
        busy: false,
        disabled: false,
        onClick: install.onDownload || primary?.onClick,
      };
    } else if (install?.state === 'downloading') {
      primary = {
        label: 'Download',
        busyLabel: 'Downloading\u2026',
        busy: true,
        disabled: false,
        onClick: () => {},
      };
    } else if (primary) {
      const defaultVerb = toolRecord?.verb || 'Scan';
      const label = primary.label || defaultVerb;
      const busyFromApprovalOrQueue = Boolean(approval || effectiveStatus === 'queued');
      const busyFromCancelling = effectiveStatus === 'cancelling';
      const busy =
        primary.busy !== undefined
          ? primary.busy
          : Boolean(scan?.isBusy || busyFromApprovalOrQueue || busyFromCancelling);
      let busyLabel = primary.busyLabel || busyLabelFor(label);
      if (busyFromApprovalOrQueue) busyLabel = 'Queued\u2026';
      else if (busyFromCancelling) busyLabel = 'Cancelling\u2026';

      primary = {
        ...primary,
        label,
        busy,
        busyLabel,
        disabled: Boolean(primary.disabled || loading || turnedOff || disabledReason),
      };
    }

    // History slot only appears when runs exist (unless explicitly passed with scan === null)
    const history =
      actions.history && (!scan || scan.runCount > 0 || scan.hasEverRun)
        ? actions.history
        : null;

    return {
      ...actions,
      primary,
      history,
      fixedMore,
    };
  }, [
    isStructuredActions,
    actions,
    install,
    toolRecord,
    approval,
    effectiveStatus,
    scan,
    loading,
    turnedOff,
    disabledReason,
    fixedMore,
  ]);

  const showRunStrip = useMemo(() => {
    if (runStrip === false || loading) return false;
    if (turnedOff || install || approval || disabledReason || deprecation) return true;
    if (runStrip && typeof runStrip === 'object') return true;
    if (kind === 'pipeline' || kind === 'list' || kind === 'utility') return false;
    if (kind === 'manual' && !isLive) return false;
    if (kind === 'workspace' && !scan) return false;
    return Boolean(scan) || kind === 'scan';
  }, [runStrip, loading, turnedOff, install, approval, disabledReason, deprecation, kind, isLive, scan]);

  const handleRunStripCancel = useMemo(() => {
    if (typeof onCancel === 'function') return onCancel;
    if (effectiveToolKey && scan?.canCancel) {
      return () => scanActions.cancel();
    }
    return null;
  }, [onCancel, effectiveToolKey, scan?.canCancel, scanActions]);

  const handleTurnOffConfirm = async (scope) => {
    setTurnOffOpen(false);
    if (typeof onTurnOff === 'function') {
      await onTurnOff(effectiveToolKey, scope);
      return;
    }
    if (effectiveToolKey) {
      await prefs.turnOff(effectiveToolKey, scope);
    }
  };

  const handleTurnOn = () => {
    if (typeof onTurnOn === 'function') {
      onTurnOn(effectiveToolKey, turnedOff);
      return;
    }
    if (effectiveToolKey) {
      prefs.turnOn(effectiveToolKey, turnedOff);
    }
  };

  const HeadingTag = headingLevel === 2 ? 'h2' : headingLevel === 4 ? 'h4' : 'h3';
  const safeId = (cardKey || effectiveToolKey || displayTitle || 'card')
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-');
  const headingId = `card-${safeId}-name`;

  const displayMetrics = useMemo(() => {
    if (!Array.isArray(metrics) || metrics.length === 0) return [];
    if (loading) {
      return metrics.map((m) => ({ ...m, loading: true }));
    }
    return metrics;
  }, [metrics, loading]);

  const cardClasses = [
    'af-tool',
    isFullWidth ? 'is-wide' : '',
    isLive ? 'is-live' : '',
    stale ? 'is-stale' : '',
    className,
  ]
    .filter(Boolean)
    .join(' ');

  const staleTitle = stale
    ? (typeof stale === 'string' ? stale : 'Last update failed. Retrying.')
    : undefined;

  if (lessonCtx?.active) {
    // Pipeline / list cards unwrap their inner steps directly into the lesson step list.
    if (Array.isArray(steps) && steps.length > 0 && (kind === 'pipeline' || kind === 'list')) {
      const hasFootActions = Boolean(
        structuredActions &&
          ((structuredActions.views && structuredActions.views.length > 0) ||
            structuredActions.configure ||
            structuredActions.history ||
            (structuredActions.more && structuredActions.more.length > 0))
      );
      return (
        <div
          className="af-lesson-pipeline-block"
          data-card={cardKey || effectiveToolKey || undefined}
          data-status={effectiveStatus}
        >
          <StepList
            steps={steps}
            variant={stepsVariant || (kind === 'list' ? 'branching' : 'linear')}
            name={displayTitle}
          />
          {children && <div className="af-lesson-step-extra">{children}</div>}
          {hasFootActions && (
            <div className="af-lesson-pipeline-foot">
              <ActionBar
                actions={{
                  views: structuredActions.views,
                  history: structuredActions.history,
                  configure: structuredActions.configure,
                  more: structuredActions.more,
                  fixedMore,
                }}
                name={displayTitle}
                meta={actionMeta}
                size="small"
              />
            </div>
          )}
        </div>
      );
    }

    const resolvedStepKey = (() => {
      if (cardKey && lessonCtx.stepsByKey?.has(cardKey)) return cardKey;
      const prefix = `${lessonCtx.workflowKey}/${lessonCtx.sectionId}/`;
      if (effectiveToolKey && lessonCtx.stepsByKey?.has(prefix + effectiveToolKey)) {
        return prefix + effectiveToolKey;
      }
      if (effectiveToolKey && lessonCtx.stepsByTool?.has(effectiveToolKey)) {
        return lessonCtx.stepsByTool.get(effectiveToolKey).key;
      }
      return null;
    })();
    const stepProg = resolvedStepKey ? lessonCtx.stepsByKey?.get(resolvedStepKey) : null;
    const stepText = resolvedStepKey ? getStepText(resolvedStepKey) : null;

    const isDone = stepProg
      ? stepProg.state === 'done'
      : effectiveStatus === 'completed' || effectiveStatus === 'partial';
    const isSkipped = Boolean(stepProg?.state === 'skipped' || turnedOff);
    const isNothing = stepProg?.state === 'nothing';
    const isHand = stepProg?.type === 'hand' || kind === 'manual';
    const isNext = Boolean(
      resolvedStepKey &&
        lessonCtx.nextStepKey === resolvedStepKey &&
        !isDone &&
        !isSkipped &&
        !isNothing &&
        !isLive
    );
    const isMuted = isSkipped || isNothing;
    const isRunning = isLive && effectiveStatus !== 'paused';

    // Summarize real metrics for the completed step line & check if >0 found for "Look at:".
    const numericMetrics = (Array.isArray(metrics) ? metrics : []).filter(
      (m) => m && typeof m.value === 'number'
    );
    const primaryMetric = numericMetrics.find((m) => m.value > 0) || numericMetrics[0] || null;
    const hasPositiveResult = numericMetrics.some((m) => m.value > 0);
    const doneResultLine = (() => {
      if (numericMetrics.length > 0) {
        const summaryParts = numericMetrics.map(
          (m) => `${formatCount(m.value)} ${String(m.label || '')}`
        );
        if (scan?.durationLabel) summaryParts.push(`in ${scan.durationLabel}`);
        return summaryParts.join(' \u00b7 ');
      }
      if (!isHand) {
        return scan?.durationLabel ? `Completed in ${scan.durationLabel}` : 'Completed';
      }
      return stepText?.line || displayDesc;
    })();

    const showInlineRunStrip = Boolean(
      showRunStrip &&
        (isLive ||
          effectiveStatus === 'failed' ||
          effectiveStatus === 'partial' ||
          scan?.startError ||
          turnedOff ||
          disabledReason ||
          install ||
          approval ||
          deprecation)
    );

    const stepFresh = resolvedStepKey ? lessonCtx.assetChanges?.steps?.[resolvedStepKey] : null;
    const ranInFreshRound = Boolean(stepFresh) && !isLive;
    const freshHits = (Number(stepFresh?.new) || 0) + (Number(stepFresh?.back) || 0);
    const isStaleDone =
      isDone &&
      !isLive &&
      !ranInFreshRound &&
      Boolean(stepProg?.at) &&
      isAtLeast24HoursAgo(stepProg.at);

    let lineText = '';
    if (turnedOff) {
      lineText = '';
    } else if (isSkipped) {
      lineText = "Skipped. It doesn't count against you.";
    } else if (isNothing) {
      lineText = 'Nothing to test here.';
    } else if (isDone && !isLive && ranInFreshRound) {
      lineText =
        doneResultLine && doneResultLine !== 'Completed'
          ? `Just now. ${doneResultLine}.`
          : 'Just now.';
    } else if (isStaleDone) {
      const whenStr = formatFreshDate(stepProg.at);
      lineText =
        doneResultLine && doneResultLine !== 'Completed'
          ? `Last run ${whenStr}. ${doneResultLine}.`
          : `Last run ${whenStr}.`;
    } else if (isDone && !isLive) {
      lineText = doneResultLine;
    } else {
      lineText = stepText?.line || displayDesc;
    }

    const firstView =
      structuredActions?.views && structuredActions.views.length > 0
        ? structuredActions.views[0]
        : null;
    const overflowItems = [];
    if (isDone && !isHand && !isStaleDone && structuredActions?.primary) {
      overflowItems.push({
        id: 'row-run-again',
        group: 'actions',
        label: 'Run again',
        disabled: Boolean(structuredActions.primary.disabled || structuredActions.primary.busy),
        onClick: structuredActions.primary.onClick,
      });
    }
    if (isDone && isHand && resolvedStepKey) {
      overflowItems.push({
        id: 'row-mark-undone',
        group: 'actions',
        label: 'Mark not done',
        onClick: () => lessonCtx.setMark(resolvedStepKey, ''),
      });
    }
    if (structuredActions?.views && structuredActions.views.length > 1) {
      for (let vi = 1; vi < structuredActions.views.length; vi += 1) {
        const v = structuredActions.views[vi];
        if (!v) continue;
        overflowItems.push({
          id: `row-view-${vi}`,
          group: 'views',
          label: v.label,
          disabled: Boolean(v.disabled),
          onClick: v.onClick,
        });
      }
    }
    if (structuredActions?.configure) {
      overflowItems.push({
        id: 'row-configure',
        group: 'config',
        label: 'Configure',
        disabled: Boolean(structuredActions.configure.disabled),
        onClick: structuredActions.configure.onClick,
      });
    }
    if (structuredActions?.history) {
      overflowItems.push({
        id: 'row-history',
        group: 'config',
        label: 'History',
        disabled: Boolean(structuredActions.history.disabled),
        onClick: structuredActions.history.onClick,
      });
    }
    for (const m of structuredActions?.more || []) {
      if (m) overflowItems.push(m);
    }
    for (const fm of fixedMore) {
      if (fm) overflowItems.push(fm);
    }

    return (
      <article
        ref={effectiveToolKey ? visibilityRef : undefined}
        className={`af-lesson-step-row${isMuted ? ' is-muted' : ''}${isLive ? ' is-live' : ''}`}
        data-card={cardKey || effectiveToolKey || undefined}
        data-status={effectiveStatus}
        aria-labelledby={displayTitle ? headingId : undefined}
        title={staleTitle}
      >
        <div className="af-lesson-step-mainline">
          {isRunning ? (
            <ProgressRing state="running" size={32} label="Running" />
          ) : isDone && !isLive ? (
            <ProgressRing percent={100} state="done" size={32} label="Done" />
          ) : isMuted ? (
            <span
              className="af-lesson-step-badge is-muted"
              aria-label={isSkipped ? 'Skipped' : 'Nothing to do'}
            >
              -
            </span>
          ) : (
            <span className={`af-lesson-step-badge${isNext || isLive ? ' is-next' : ''}`}>
              {stepProg?.displayNum || 1}
            </span>
          )}

          <div className="af-lesson-step-copy">
            <div className="af-lesson-step-title-row">
              <HeadingTag id={headingId} className="af-lesson-step-title">
                {displayTitle}
              </HeadingTag>
              {upstreamUrl && (
                <a
                  className="af-tool-repo"
                  href={upstreamUrl}
                  target="_blank"
                  rel="noopener noreferrer"
                  aria-label={upstreamLinkLabel(displayTitle, upstreamUrl, false)}
                  title={upstreamLinkLabel(displayTitle, upstreamUrl, false)}
                >
                  <i className="bi bi-box-arrow-up-right" aria-hidden="true" />
                </a>
              )}
              {effectiveToolKey && helpPanel && (
                <button
                  type="button"
                  className="af-tool-repo"
                  aria-label={`Help for ${displayTitle}`}
                  title={`Help for ${displayTitle}`}
                  onClick={() => helpPanel.openToolHelp(effectiveToolKey)}
                >
                  <i className="bi bi-question-circle" aria-hidden="true" />
                </button>
              )}
              {tags.length > 0 && (
                <span className="af-tool-tags">
                  {tags.map((t) => (
                    <span key={t} className="af-badge">
                      {t}
                    </span>
                  ))}
                </span>
              )}
              {(isLive || effectiveStatus === 'failed' || effectiveStatus === 'partial') && renderPill()}
            </div>

            {lineText && <p className="af-lesson-step-line">{lineText}</p>}

            {isDone && !isLive && hasPositiveResult && stepText?.look && (
              <p className="af-lesson-step-look">
                <b>Look at:</b> {stepText.look}
              </p>
            )}

            {severity && <SeveritySummary counts={severity} hideZero />}

            {showInlineRunStrip && (
              <RunStrip
                scan={scan}
                toolKey={effectiveToolKey}
                name={displayTitle}
                disabledReason={disabledReason}
                turnedOff={turnedOff}
                canTurnOn={canTurnOn}
                onTurnOn={handleTurnOn}
                install={install}
                approval={approval}
                deprecation={deprecation}
                onCancel={handleRunStripCancel}
                {...(runStrip && typeof runStrip === 'object' ? runStrip : {})}
              />
            )}
          </div>

          <div className="af-lesson-step-actions">
            {ranInFreshRound && (
              freshHits > 0 ? (
                <span className="af-fresh-note">
                  {formatFreshStepBadge(stepFresh.new || 0, stepFresh.back || 0)}
                </span>
              ) : (
                <span className="af-fresh-note">Nothing new</span>
              )
            )}

            {resolvedStepKey && !isDone && !isLive && !turnedOff && !isNothing && (
              <Button
                tier="link"
                size="sm"
                onClick={() => lessonCtx.setMark(resolvedStepKey, isSkipped ? '' : 'skipped')}
              >
                {isSkipped ? 'Bring it back' : 'Skip'}
              </Button>
            )}

            {!isSkipped && !turnedOff && structuredActions?.primary && (!isDone || isHand || isStaleDone) && (
              <Button
                tier={!isHand && isNext ? 'primary' : 'secondary'}
                size="md"
                busy={Boolean(structuredActions.primary.busy)}
                busyLabel={structuredActions.primary.busyLabel}
                disabled={Boolean(structuredActions.primary.disabled)}
                title={structuredActions.primary.title}
                onClick={structuredActions.primary.onClick}
              >
                {isStaleDone && !structuredActions.primary.keepLabel
                  ? (isHand ? 'Do it again' : 'Run again')
                  : structuredActions.primary.label}
              </Button>
            )}

            {isHand && resolvedStepKey && (!isDone || isStaleDone) && !isSkipped && !turnedOff && (
              <Button
                tier={isNext && !isDone ? 'primary' : 'secondary'}
                size="md"
                onClick={() => lessonCtx.setMark(resolvedStepKey, 'done')}
              >
                Mark as done
              </Button>
            )}

            {!isSkipped && !turnedOff && firstView && (isDone || !firstView.disabled) && (
              <Button
                tier="secondary"
                size="md"
                disabled={Boolean(firstView.disabled)}
                title={firstView.title}
                onClick={firstView.onClick}
              >
                {firstView.label}
              </Button>
            )}

            {overflowItems.length > 0 && (
              <OverflowMenu
                label={`More actions for ${displayTitle}`}
                items={overflowItems}
              />
            )}
          </div>
        </div>

        {scanActions.confirmCancelOpen && scanActions.confirmConfig && (
          <InlineConfirm
            open
            tone="danger"
            title={scanActions.confirmConfig.title}
            body={scanActions.confirmConfig.body}
            confirmLabel={`Cancel ${String(scanActions.confirmConfig.confirmLabel || 'scan').replace(/^Cancel\s+/i, '')}`}
            cancelLabel={scanActions.confirmConfig.cancelLabel || 'Keep running'}
            pending={scanActions.cancelling}
            error={scanActions.cancelError}
            onConfirm={scanActions.confirmCancel}
            onCancel={scanActions.dismissConfirm}
          />
        )}

        {scanActions.acknowledgePrompt && (
          <InlineConfirm
            open
            tone="primary"
            title={scanActions.acknowledgePrompt.title}
            body={scanActions.acknowledgePrompt.reason}
            confirmLabel="Run anyway"
            cancelLabel="Cancel"
            onConfirm={scanActions.confirmAcknowledge}
            onCancel={scanActions.dismissAcknowledge}
          />
        )}

        {children && <div className="af-lesson-step-extra">{children}</div>}

        <TurnOffConfirmDialog
          open={turnOffOpen}
          toolName={displayTitle}
          isAdmin={isAdmin}
          onConfirm={handleTurnOffConfirm}
          onCancel={() => setTurnOffOpen(false)}
        />
      </article>
    );
  }

  return (
    <article
      ref={effectiveToolKey ? visibilityRef : undefined}
      className={cardClasses}
      data-card={cardKey || effectiveToolKey || undefined}
      data-status={effectiveStatus}
      aria-labelledby={displayTitle ? headingId : undefined}
      title={staleTitle}
    >
      <div className="af-tool-head">
        <div className="af-tool-titles">
          <div className="af-tool-name-row">
            <HeadingTag id={headingId} className="af-tool-name">
              {displayTitle}
            </HeadingTag>
            {upstreamUrl && (
              <a
                className="af-tool-repo"
                href={upstreamUrl}
                target="_blank"
                rel="noopener noreferrer"
                aria-label={upstreamLinkLabel(displayTitle, upstreamUrl, false)}
                title={upstreamLinkLabel(displayTitle, upstreamUrl, false)}
              >
                <i className="bi bi-box-arrow-up-right" aria-hidden="true" />
              </a>
            )}
            {effectiveToolKey && helpPanel && (
              <button
                type="button"
                className="af-tool-repo"
                aria-label={`Help for ${displayTitle}`}
                title={`Help for ${displayTitle}`}
                onClick={() => helpPanel.openToolHelp(effectiveToolKey)}
              >
                <i className="bi bi-question-circle" aria-hidden="true" />
              </button>
            )}
            {tags.length > 0 && (
              <span className="af-tool-tags">
                {tags.map((t) => (
                  <span key={t} className="af-badge">
                    {t}
                  </span>
                ))}
              </span>
            )}
          </div>
          {displayDesc && (
            <p className="af-tool-desc" title={displayDesc}>
              {displayDesc}
            </p>
          )}
        </div>
        {renderPill()}
      </div>

      {displayMetrics.length > 0 && (
        <MetricGrid metrics={displayMetrics} variant={metricsVariant} />
      )}

      {severity && <SeveritySummary counts={severity} hideZero />}

      {children && <div className="af-tool-extra">{children}</div>}

      {Array.isArray(steps) && steps.length > 0 && (
        <StepList
          steps={steps}
          variant={stepsVariant || (kind === 'list' ? 'branching' : 'linear')}
          name={displayTitle}
        />
      )}

      {showRunStrip && (
        <RunStrip
          scan={scan}
          toolKey={effectiveToolKey}
          name={displayTitle}
          disabledReason={disabledReason}
          turnedOff={turnedOff}
          canTurnOn={canTurnOn}
          onTurnOn={handleTurnOn}
          install={install}
          approval={approval}
          deprecation={deprecation}
          onCancel={handleRunStripCancel}
          {...(runStrip && typeof runStrip === 'object' ? runStrip : {})}
        />
      )}

      {scanActions.confirmCancelOpen && scanActions.confirmConfig && (
        <InlineConfirm
          open
          tone="danger"
          title={scanActions.confirmConfig.title}
          body={scanActions.confirmConfig.body}
          confirmLabel={`Cancel ${String(scanActions.confirmConfig.confirmLabel || 'scan').replace(/^Cancel\s+/i, '')}`}
          cancelLabel={scanActions.confirmConfig.cancelLabel || 'Keep running'}
          pending={scanActions.cancelling}
          error={scanActions.cancelError}
          onConfirm={scanActions.confirmCancel}
          onCancel={scanActions.dismissConfirm}
        />
      )}

      {scanActions.acknowledgePrompt && (
        <InlineConfirm
          open
          tone="primary"
          title={scanActions.acknowledgePrompt.title}
          body={scanActions.acknowledgePrompt.reason}
          confirmLabel="Run anyway"
          cancelLabel="Cancel"
          onConfirm={scanActions.confirmAcknowledge}
          onCancel={scanActions.dismissAcknowledge}
        />
      )}

      {isStructuredActions ? (
        <ActionBar actions={structuredActions} name={displayTitle} meta={actionMeta} />
      ) : actions ? (
        <div className="af-actions">{actions}</div>
      ) : fixedMore.length > 0 ? (
        <ActionBar actions={{ fixedMore }} name={displayTitle} meta={actionMeta} />
      ) : null}

      <TurnOffConfirmDialog
        open={turnOffOpen}
        toolName={displayTitle}
        isAdmin={isAdmin}
        onConfirm={handleTurnOffConfirm}
        onCancel={() => setTurnOffOpen(false)}
      />
    </article>
  );
}
