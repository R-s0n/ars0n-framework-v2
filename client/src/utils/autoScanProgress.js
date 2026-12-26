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
  if (Array.isArray(input)) return new Set(input);
  return new Set(Object.keys(input).filter((k) => Boolean(input[k])));
}

/**
 * Computes Auto scan progress by enabled step (for the bar) and by Wildcard section (for labels
 * and the Overview Auto scan panel). See BUILD-SPEC 1.7.5.
 *
 * `workflow` is the target's effective workflow. With a custom one, the steps and tools it leaves
 * out are skipped here by the same rule the server uses, and its own numbers and titles are shown.
 */
export function computeAutoScanProgress({
  config = null,
  currentStep = 'idle',
  stepsRun = [],
  stepStatus = {},
  turnedOff = null,
  workflow = null,
} = {}) {
  const customSections = workflow?.customWorkflowId
    ? new Map((workflow.sections || []).map((s) => [s.id, s]))
    : null;
  const turnedOffSet = normalizeSet(turnedOff);
  const doneSet = new Set(Array.isArray(stepsRun) ? stepsRun : []);
  const currentPos = AUTO_SCAN_STEP_ORDER.indexOf(currentStep);
  const isCompleted = currentStep === 'completed';

  const enabledList = [];
  const steps = AUTO_SCAN_STEP_ORDER.map((key, idx) => {
    const configKey = AUTO_SCAN_STEP_CONFIG_KEY[key];
    const toolKey = AUTO_SCAN_TOOLKEY_BY_STEP[key];
    const isTurnedOff = Boolean(toolKey && turnedOffSet.has(toolKey));
    const isConfigEnabled = config ? config[configKey] === true : true;
    const ownSection = customSections?.get(AUTO_SCAN_STEP_SECTION[key]);
    const isLeftOut = Boolean(
      customSections && (!ownSection || (toolKey && ownSection.offTools?.has(toolKey)))
    );
    const enabled = isConfigEnabled && !isTurnedOff && !isLeftOut;

    let state = 'next';
    let skipReason = null;
    if (!enabled) {
      state = 'skipped';
      skipReason = isLeftOut ? 'not_in_workflow' : isTurnedOff ? 'turned_off' : 'disabled';
    } else if (isCompleted || doneSet.has(key) || (currentPos > idx && currentPos >= 0)) {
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
      skipText:
        skipReason === 'turned_off'
          ? 'Skipped: turned off'
          : skipReason === 'not_in_workflow'
            ? 'Skipped: not in this workflow'
            : skipReason === 'disabled'
              ? 'Skipped: disabled in configuration'
              : null,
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
      const doneCount = steps.filter((s) => s.state === 'done').length;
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
    } else if (doneSecSteps.length === enabledSecSteps.length) {
      state = hasProblem ? 'partial' : 'done';
    }

    return {
      sectionId: sec.id,
      index: sec.index,
      title: sec.title,
      state,
      skipText,
      stepsEnabled: enabledSecSteps.length,
      stepsDone: doneSecSteps.length,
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
