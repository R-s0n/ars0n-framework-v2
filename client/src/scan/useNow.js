import { useSyncExternalStore } from 'react';

let now = Date.now();
let timer = null;
const listeners = new Set();

function tick() {
  now = Date.now();
  listeners.forEach((listener) => listener());
}

const noopSubscribe = () => () => {};

/**
 * Subscribe to the single app-wide 1-second clock (BUILD-SPEC 2.11.10).
 * Starts on first subscriber and clears automatically when the last unsubscribes.
 */
export function subscribeNow(cb) {
  listeners.add(cb);
  if (!timer) {
    now = Date.now();
    timer = setInterval(tick, 1000);
  }
  return () => {
    listeners.delete(cb);
    if (listeners.size === 0 && timer) {
      clearInterval(timer);
      timer = null;
    }
  };
}

export function getNowListenerCount() {
  return listeners.size;
}

if (typeof document !== 'undefined' && typeof document.addEventListener === 'function') {
  document.addEventListener('visibilitychange', () => {
    if (!document.hidden && listeners.size > 0) {
      tick();
    }
  });
}

/**
 * Shared clock hook. Minute subscribers re-render only when the minute bucket changes.
 */
export function useNow(granularity = 'second', enabled = true) {
  const unit = granularity === 'minute' ? 60000 : 1000;
  return useSyncExternalStore(
    enabled ? subscribeNow : noopSubscribe,
    () => (granularity === 'minute' ? Math.floor(now / unit) * unit : now),
    () => (granularity === 'minute' ? Math.floor(Date.now() / unit) * unit : Date.now())
  );
}

export default useNow;
