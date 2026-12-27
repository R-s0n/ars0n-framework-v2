import {
  AUTO_SCAN_SECTIONS,
  AUTO_SCAN_STEP_CONFIG_KEY,
  AUTO_SCAN_STEP_LABELS,
  AUTO_SCAN_STEP_ORDER,
  AUTO_SCAN_STEP_SECTION,
  AUTO_SCAN_STEP_TOOL,
  AUTO_SCAN_TOOLKEY_BY_STEP,
} from './autoScanConstants';
import { computeDisplayIndexMap } from '../workspace/sections/derive';

function normalizeSet(input) {
  if (!input) return new Set();
  if (input instanceof Set) return input;
  if (input instanceof Map) return new Set([...input].filter(([, on]) => Boolean(on)).map(([key]) => key));
  if (Array.isArray(input)) return new Set(input);
  return new Set(Object.keys(input).filter((k) => Boolean(input[k])));
}

const SKIP_TEXT = {
  turned_off: 'Skipped: turned off',
  not_in_workflow: 'Skipped: not in this workflow',
  disabled: 'Skipped: disabled in configuration',
};

/**
 * The outcome of one step as the server recorded it on the session, or null when it recorded none.
 * steps_run also holds the steps that failed, so a failure is looked up first.
 */
export function recordedStepOutcome(session, key) {
  const failed = session?.failed_steps;
  if (failed && Object.prototype.hasOwnProperty.call(failed, key)) {
    return { state: 'failed', reason: failed[key] ? String(failed[key]) : '' };
  }
  if (Array.isArray(session?.steps_run) && session.steps_run.includes(key)) return { state: 'done' };
  const skipped = Array.isArray(session?.skipped_steps)
    ? session.skipped_steps.find((entry) => entry?.step === key)
    : null;
  return skipped ? { state: 'skipped', reason: skipped.reason || 'turned_off' } : null;
}

export function skipTextFor(reason) {
  return SKIP_TEXT[reason] || 'Skipped';
}

/**
 * Computes Auto scan progress by enabled step (for the bar) and by Wildcard section (for labels
 * and the Overview Auto scan panel). See BUILD-SPEC 1.7.5.
 *
 * `workflow` is the target's effective workflow. With a custom one, the steps and tools it leaves
 * out are skipped here by the same rule the server uses, and its own numbers and titles are shown.
 *
 * `session` holds what the server recorded for the run. With `finished`, only that record and the
 * configuration of the run count: a tool that was turned off afterwards did run.
 */
export function computeAutoScanProgress({
  config = null,
  currentStep = 'idle',
  session = null,
  finished = false,
  stepStatus = {},
  turnedOff = null,
  workflow = null,
} = {}) {
  const customSections = workflow?.customWorkflowId
    ? new Map((workflow.sections || []).map((s) => [s.id, s]))
    : null;
  const turnedOffSet = normalizeSet(turnedOff);
  const currentPos = AUTO_SCAN_STEP_ORDER.indexOf(currentStep);
  const isCompleted = currentStep === 'completed';

  const enabledList = [];
  const steps = AUTO_SCAN_STEP_ORDER.map((key, idx) => {
    const configKey = AUTO_SCAN_STEP_CONFIG_KEY[key];
    const toolKey = AUTO_SCAN_TOOLKEY_BY_STEP[key];
    const recorded = recordedStepOutcome(session, key);
    const isTurnedOff = !finished && Boolean(toolKey && turnedOffSet.has(toolKey));
    const isConfigEnabled = config ? config[configKey] === true : true;
    const ownSection = customSections?.get(AUTO_SCAN_STEP_SECTION[key]);
    const isLeftOut = !finished && Boolean(
      customSections && (!ownSection || (toolKey && ownSection.offTools?.has(toolKey)))
    );
    const hasRun = recorded?.state === 'done' || recorded?.state === 'failed';
    const enabled = hasRun
      || (recorded?.state !== 'skipped' && isConfigEnabled && !isTurnedOff && !isLeftOut);

    let state = 'next';
    let skipReason = null;
    if (!enabled) {
      state = 'skipped';
      skipReason = recorded?.reason
        || (isLeftOut ? 'not_in_workflow' : isTurnedOff ? 'turned_off' : 'disabled');
    } else if (hasRun) {
      state = recorded.state;
    } else if (finished) {
      state = 'not_reached';
    } else if (isCompleted || (currentPos > idx && currentPos >= 0)) {
      state = 'done';
    } else if (key === currentStep) {
      state = 'current';
    }

    if (enabled) {
      enabledList.push(key);
    }

    return {
      key,
      label: AUTO_SCAN_STEP_LABELS[key] || key,
      tool: AUTO_SCAN_STEP_TOOL[key] || key,
      sectionId: AUTO_SCAN_STEP_SECTION[key] || null,
      state,
      skipReason,
      skipText: skipReason ? skipTextFor(skipReason) : null,
      failText: state === 'failed' ? ['Failed', recorded.reason].filter(Boolean).join(': ') : null,
      status: stepStatus?.[key] || null,
    };
  });

  const stepCount = enabledList.length;
  let stepIndex = null;
  if (isCompleted) {
    stepIndex = stepCount;
  } else if (currentStep && currentStep !== 'idle') {
    const pos = enabledList.indexOf(currentStep);
    if (pos >= 0) {
      stepIndex = pos + 1;
    } else if (currentPos >= 0) {
      const doneCount = steps.filter((s) => s.state === 'done' || s.state === 'failed').length;
      stepIndex = Math.min(stepCount, doneCount + 1);
    }
  }

  let percent = 0;
  if (isCompleted) {
    percent = 100;
  } else if (stepCount > 0 && stepIndex !== null) {
    percent = Math.max(0, Math.min(99, Math.round(((stepIndex - 1) / stepCount) * 100)));
  }

  const ownIndexMap = customSections ? computeDisplayIndexMap(workflow.sections) : null;
  const scanSections = customSections
    ? AUTO_SCAN_SECTIONS.filter((s) => customSections.has(s.id)).map((s) => ({
        ...s,
        index: ownIndexMap.get(s.id) || s.index,
        title: customSections.get(s.id).title || s.title,
      }))
    : AUTO_SCAN_SECTIONS;
  const sectionCount = scanSections.length;
  const currentSectionId = AUTO_SCAN_STEP_SECTION[currentStep] || null;
  const currentSectionObj = currentSectionId
    ? scanSections.find((s) => s.id === currentSectionId) || null
    : null;
  const sectionIndex = currentSectionObj ? currentSectionObj.index : null;
  const stepTool = AUTO_SCAN_STEP_TOOL[currentStep] || null;
  const label =
    currentSectionObj && stepTool
      ? `Section ${currentSectionObj.index} of ${sectionCount}: ${currentSectionObj.title} (${stepTool})`
      : null;

  const sections = scanSections.map((sec) => {
    const secSteps = steps.filter((s) => s.sectionId === sec.id);
    const enabledSecSteps = secSteps.filter((s) => s.state !== 'skipped');
    const doneSecSteps = enabledSecSteps.filter((s) => s.state === 'done');
    const hasCurrent = secSteps.some((s) => s.state === 'current');
    const failedCount = enabledSecSteps.filter((s) => s.state === 'failed').length;
    const hasProblem = enabledSecSteps.some(
      (s) => s.status === 'failed' || s.status === 'partial'
    );

    let state = 'next';
    let skipText = null;
    if (hasCurrent) {
      state = 'current';
    } else if (enabledSecSteps.length === 0) {
      state = 'skipped';
      const firstReason = secSteps[0]?.skipReason;
      const sameReason = secSteps.length > 0 && secSteps.every((s) => s.skipReason === firstReason);
      skipText = sameReason ? secSteps[0].skipText : 'Skipped: disabled in configuration';
    } else if (failedCount === enabledSecSteps.length) {
      state = 'failed';
    } else if (doneSecSteps.length + failedCount === enabledSecSteps.length) {
      state = failedCount > 0 || hasProblem ? 'partial' : 'done';
    } else if (finished) {
      state = doneSecSteps.length + failedCount > 0 ? 'partial' : 'not_reached';
    }

    return {
      sectionId: sec.id,
      index: sec.index,
      title: sec.title,
      state,
      skipText,
      stepsEnabled: enabledSecSteps.length,
      stepsDone: doneSecSteps.length,
      failedCount,
      steps: secSteps,
    };
  });

  return {
    stepIndex,
    stepCount,
    stepLabel: AUTO_SCAN_STEP_LABELS[currentStep] || null,
    sectionIndex,
    sectionCount,
    label,
    percent,
    steps,
    sections,
  };
}

export default computeAutoScanProgress;
