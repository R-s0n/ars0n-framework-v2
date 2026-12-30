import { afterEach, beforeEach, expect, test, vi } from 'vitest';
import { openTargetUrl } from './extensionBridge';

const URL_ = 'https://shop.northwind.example';
const answer = (data) => window.dispatchEvent(new MessageEvent('message', { data: { __ars0n: '__ars0n_framework__', action: 'openTargetResult', ...data }, source: window }));

beforeEach(() => {
  vi.useFakeTimers();
  vi.spyOn(window, 'open').mockReturnValue(null);
  vi.spyOn(window, 'postMessage').mockImplementation(() => {});
});
afterEach(() => {
  vi.useRealTimers();
  vi.restoreAllMocks();
});

test('without the extension the tab opens the usual way, once', async () => {
  const opened = openTargetUrl(URL_, 't1');
  expect(window.postMessage).toHaveBeenCalledWith(
    expect.objectContaining({ __ars0n: '__ars0n_framework__', action: 'openTarget', url: URL_, scopeTargetId: 't1' }), window.location.origin,
  );
  expect(window.open).not.toHaveBeenCalled();
  vi.runAllTimers();
  expect(await opened).toBe(false);
  answer({ opened: false });
  expect(window.open.mock.calls).toEqual([[URL_, '_blank', 'noopener,noreferrer']]);
});

test('an extension that records opens it, so this page does not', async () => {
  const opened = openTargetUrl(URL_, 't1');
  answer({ opened: true });
  expect(await opened).toBe(true);
  vi.runAllTimers();
  expect(window.open).not.toHaveBeenCalled();
});

test('an extension that does not record leaves it to this page at once', async () => {
  const opened = openTargetUrl(URL_, 't1');
  answer({ opened: false });
  expect(await opened).toBe(false);
  vi.runAllTimers();
  expect(window.open).toHaveBeenCalledTimes(1);
});

test('the extension stops before this page takes over', () => {
  openTargetUrl(URL_, 't1');
  const { until } = window.postMessage.mock.calls[0][0];
  vi.advanceTimersByTime(until - Date.now());
  expect(window.open).not.toHaveBeenCalled();
  vi.runAllTimers();
  expect(window.open).toHaveBeenCalledTimes(1);
});
