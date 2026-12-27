// @vitest-environment node
import { describe, test, expect } from 'vitest';
import { formatActivityCancelledLine, mapServerActivityItem, mapServerStop } from './activityMapper';

const stop = (reason, detail = null) => mapServerStop({ by: 'limit', reason, detail });

describe('mapServerStop', () => {
  test.each([
    ['run_time_limit', '2700', 'at the 45-minute run limit'],
    ['run_time_limit', '5400', 'at the 90-minute run limit'],
    ['run_time_limit', '3600', 'at the 1-hour run limit'],
    ['run_time_limit', 7200, 'at the 2-hour run limit'],
    ['run_time_limit', '', 'at the run limit'],
    ['run_time_limit', null, 'at the run limit'],
    ['safety_limit', 'rate_limited', 'when the target started rate limiting'],
    ['safety_limit', 'some_new_rule', 'by a safety limit'],
    ['safety_limit', null, 'by a safety limit'],
  ])('%s with detail %s reads "Cancelled %s"', (reason, detail, words) => {
    const mapped = stop(reason, detail);
    expect(mapped.reason).toBe(words);
    expect(formatActivityCancelledLine({ stop: mapped })).toContain(`Cancelled ${words}`);
  });

  test('an unanswered approval is not shown as a limit', () => {
    expect(stop('approval_timeout').actor).toBe('no_answer');
  });
});

describe('mapServerActivityItem', () => {
  const item = { kind: 'amass', run_id: '1', state: 'partial', error: 'Stopped at the run limit.' };

  test('a partial run says why, a completed run does not', () => {
    expect(mapServerActivityItem(item).partialReason).toBe('Stopped at the run limit.');
    expect(mapServerActivityItem({ ...item, state: 'completed' }).partialReason).toBeNull();
  });

  test('a run that waits for a code says so', () => {
    const waiting = { kind: 'session_refresh', run_id: '1', state: 'paused', waiting_for: 'your_input' };
    expect(mapServerActivityItem(waiting).progressLabel).toBe('Needs your input');
  });
});
