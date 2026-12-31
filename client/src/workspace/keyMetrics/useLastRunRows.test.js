import { act, renderHook } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { rowsOfRun } from '../../utils/scanMonitors';
import useLastRunRows from './useLastRunRows';

const run = (id, status, hour) => ({ scan_id: id, status, created_at: `2026-12-30T${hour}:00:00Z` });
const older = run('r1', 'success', '10');
const newer = run('r2', 'running', '12');
const urlFor = (id) => `/api/tool/${id}/rows`;
const flush = () => act(async () => { await new Promise((resolve) => { setTimeout(resolve, 0); }); });

let answers;

beforeEach(() => {
  answers = {};
  vi.stubGlobal('fetch', vi.fn(async (url) => {
    if (!(url in answers)) throw new Error('offline');
    return { ok: true, json: async () => answers[url] };
  }));
});

afterEach(() => {
  vi.unstubAllGlobals();
});

const open = (...props) => renderHook(([latest, runs, rows]) => useLastRunRows(latest, runs, rows, urlFor), { initialProps: props });
const done = { ...newer, status: 'success' };

// The order is the one of the monitors: the runs first, their rows after the next answer.
describe('useLastRunRows', () => {
  it('passes on what is loaded for a finished run, and null before that', async () => {
    const view = open(older, [older], null);
    expect(view.result.current).toBeNull();
    view.rerender([older, [older], rowsOfRun(older, [1, 2])]);
    expect([...view.result.current]).toEqual([1, 2]);
    view.rerender([older, [older], rowsOfRun(older, [])]);
    expect([...view.result.current]).toEqual([]);
    await flush();
    expect(fetch).not.toHaveBeenCalled();
  });

  it('keeps the rows from the start of a second run until its own are here', async () => {
    const view = open(older, [older], rowsOfRun(older, [1, 2]));
    view.rerender([newer, [newer, older], rowsOfRun(older, [1, 2])]);
    expect([...view.result.current]).toEqual([1, 2]);
    view.rerender([newer, [newer, older], rowsOfRun(newer, [])]);
    expect([...view.result.current]).toEqual([1, 2]);
    view.rerender([done, [done, older], rowsOfRun(newer, [7])]);
    expect([...view.result.current]).toEqual([1, 2]);
    view.rerender([done, [done, older], rowsOfRun(done, [7, 8, 9])]);
    expect([...view.result.current]).toEqual([7, 8, 9]);
    await flush();
    expect(fetch).not.toHaveBeenCalled();
  });

  it('takes an empty result of a second run for one', () => {
    const view = open(older, [older], rowsOfRun(older, [1, 2]));
    view.rerender([done, [done, older], rowsOfRun(older, [1, 2])]);
    expect([...view.result.current]).toEqual([1, 2]);
    view.rerender([done, [done, older], rowsOfRun(done, [])]);
    expect([...view.result.current]).toEqual([]);
  });

  it('goes back to the finished run when the second one is cancelled without rows', () => {
    const cancelled = { ...newer, status: 'cancelled' };
    const view = open(older, [older], rowsOfRun(older, [1, 2]));
    view.rerender([cancelled, [cancelled, older], rowsOfRun(cancelled, [])]);
    expect([...view.result.current]).toEqual([1, 2]);
    view.rerender([cancelled, [cancelled, older], rowsOfRun(cancelled, [5])]);
    expect([...view.result.current]).toEqual([5]);
  });

  it('shows what the first run finds, also in the moment after it ended', () => {
    const view = open(newer, [newer], rowsOfRun(newer, [1]));
    expect([...view.result.current]).toEqual([1]);
    view.rerender([done, [done], rowsOfRun(newer, [1])]);
    expect([...view.result.current]).toEqual([1]);
    view.rerender([done, [done], rowsOfRun(newer, [])]);
    expect(view.result.current).toBeNull();
    view.rerender([done, [done], rowsOfRun(done, [1, 2])]);
    expect([...view.result.current]).toEqual([1, 2]);
  });

  it('loads them once when the page is opened during the second run', async () => {
    answers['/api/tool/r1/rows'] = [1, 2, 3];
    const view = open(newer, [newer, older], rowsOfRun(newer, []));
    expect(view.result.current).toBeNull();
    await flush();
    expect([...view.result.current]).toEqual([1, 2, 3]);
    view.rerender([newer, [newer, older], rowsOfRun(newer, [])]);
    await flush();
    expect(fetch).toHaveBeenCalledTimes(1);
    view.rerender([done, [done, older], rowsOfRun(newer, [])]);
    expect([...view.result.current]).toEqual([1, 2, 3]);
  });

  it('stays without a list when that request fails, and does not ask in a loop', async () => {
    const view = open(newer, [newer, older], rowsOfRun(newer, []));
    await flush();
    view.rerender([newer, [newer, older], rowsOfRun(newer, [])]);
    await flush();
    expect(view.result.current).toBeNull();
    expect(fetch).toHaveBeenCalledTimes(1);
  });

  it('does not carry the rows over to the next target', async () => {
    const view = open(older, [older], rowsOfRun(older, [1, 2]));
    view.rerender([null, [], null]);
    expect(view.result.current).toBeNull();
    const elsewhere = run('r9', 'success', '13');
    view.rerender([elsewhere, [elsewhere], null]);
    expect(view.result.current).toBeNull();
  });
});
