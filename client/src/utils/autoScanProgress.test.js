import { describe, expect, test } from 'vitest';
import { computeAutoScanProgress } from './autoScanProgress';

const step = (progress, key) => progress.steps.find((s) => s.key === key);
const section = (progress, id) => progress.sections.find((s) => s.sectionId === id);

describe('computeAutoScanProgress', () => {
  test('a tool switched off in the preferences, which are a Map, is skipped', () => {
    const turnedOff = new Map([['amass', true], ['gau', true], ['ctl', false]]);
    const progress = computeAutoScanProgress({ currentStep: 'sublist3r', turnedOff });
    expect(step(progress, 'amass').skipText).toBe('Skipped: turned off');
    expect(step(progress, 'gau').state).toBe('skipped');
    expect(step(progress, 'ctl').state).toBe('next');
    expect(progress.stepCount).toBe(17);
    expect(section(progress, 'active-enumeration').state).toBe('skipped');
  });

  test('a failed step is shown as failed with its reason while the run goes on', () => {
    const progress = computeAutoScanProgress({
      currentStep: 'consolidate',
      session: {
        steps_run: ['amass', 'sublist3r', 'assetfinder', 'gau', 'ctl', 'subfinder'],
        failed_steps: { amass: 'The scan timed out.', gau: '' },
      },
    });
    expect(step(progress, 'amass')).toMatchObject({ state: 'failed', failText: 'Failed: The scan timed out.' });
    expect(step(progress, 'gau').failText).toBe('Failed');
    expect(section(progress, 'active-enumeration')).toMatchObject({ state: 'failed', failedCount: 1, stepsDone: 0 });
    expect(section(progress, 'subdomain-scraping')).toMatchObject({ state: 'partial', failedCount: 1, stepsDone: 4 });
    expect(section(progress, 'consolidate-round-1').state).toBe('current');
  });

  test('a finished run shows what it did, not what is switched off now', () => {
    const progress = computeAutoScanProgress({
      currentStep: 'completed',
      finished: true,
      config: { amass: true, sublist3r: true, assetfinder: true, gau: false, consolidate_httpx_round1: true },
      turnedOff: new Map([['amass', true]]),
      session: {
        steps_run: ['amass', 'sublist3r'],
        skipped_steps: [{ step: 'assetfinder', tool_key: 'assetfinder', reason: 'not_in_workflow' }],
      },
    });
    expect(step(progress, 'amass').state).toBe('done');
    expect(step(progress, 'assetfinder').skipText).toBe('Skipped: not in this workflow');
    expect(step(progress, 'gau').skipText).toBe('Skipped: disabled in configuration');
    expect(step(progress, 'consolidate').state).toBe('not_reached');
    expect(section(progress, 'consolidate-round-1').state).toBe('not_reached');
  });

  test('a session without failed_steps has no failed step', () => {
    const progress = computeAutoScanProgress({ currentStep: 'completed', session: { steps_run: ['amass'] } });
    expect(progress.steps.some((s) => s.state === 'failed')).toBe(false);
    expect(step(progress, 'nuclei').state).toBe('done');
  });
});
