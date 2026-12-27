// @vitest-environment node
import { describe, expect, it } from 'vitest';
import { newerRunSentence, resultRun } from './resultRun';

const run = (id, status, minute, result = '') => ({
  id, status, result, created_at: `2026-01-01T10:${String(minute).padStart(2, '0')}:00Z`,
});

describe('resultRun', () => {
  const first = run('first', 'success', 1, 'a.example.test');
  const second = run('second', 'success', 2, 'b.example.test');

  it('shows the last finished run while the newest one is queued or running, and says so', () => {
    for (const [status, words] of [['pending', 'is queued'], ['running', 'is running']]) {
      const latest = run('latest', status, 3);
      const shown = resultRun(latest, [first, latest, second]);
      expect(shown.id).toBe('second');
      expect(newerRunSentence(shown)).toBe(
        `The newest run ${words}. These are the results of the last finished run.`
      );
    }
  });

  it('does the same for a cancelled or failed run without results', () => {
    const cancelled = run('latest', 'cancelled', 3);
    expect(newerRunSentence(resultRun(cancelled, [cancelled, second]))).toMatch(/was cancelled/);
    expect(resultRun(run('latest', 'error', 3), [second]).id).toBe('second');
  });

  it('shows the newest run when it finished, stopped with results, or is the only one', () => {
    const done = run('latest', 'success', 3);
    expect(resultRun(done, [second])).toBe(done);
    const stopped = run('latest', 'cancelled', 3, 'c.example.test');
    expect(resultRun(stopped, [second])).toBe(stopped);
    const queued = run('latest', 'pending', 3);
    expect(resultRun(queued, [queued])).toBe(queued);
    expect(resultRun(null, [second])).toBeNull();
    expect(newerRunSentence(queued)).toBe('');
  });
});
