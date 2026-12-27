// The one place where the client polls the state of scans, and where an answer is tied to the target it
// was asked for.
//
// Every scan card polls through pollScan(). Everything stops when another target opens: App.js calls
// leaveTarget() in the same step, so no timer and no late answer of the old target writes into the new one.

let epoch = 0;
const timers = new Set();
// The running poll of each card.
const polls = new Map();

// Drop-in replacement for setTimeout(fn, delay) inside the scan monitors. The scheduled callback
// runs only if no cancellation happened in the meantime, so polls for a stale target are dropped.
export const pollTimeout = (fn, delay) => {
  const scheduledEpoch = epoch;
  const id = setTimeout(() => {
    timers.delete(id);
    if (scheduledEpoch === epoch) {
      fn();
    }
  }, delay);
  timers.add(id);
  return id;
};

// Cancel every scheduled poll. Called when the active target changes or the app unmounts, so old
// recursive polling chains stop instead of leaking and racing the new target's pollers.
export const cancelAllScanPolls = () => {
  epoch += 1;
  for (const id of timers) {
    clearTimeout(id);
  }
  timers.clear();
  polls.clear();
};

let targetEpoch = 0;
// The id of the open target, null when none is open, undefined until App.js has opened the first one.
let openTargetId;

// Called in the same step that makes another target active.
export const leaveTarget = (nextTargetId = null) => {
  targetEpoch += 1;
  openTargetId = nextTargetId;
  cancelAllScanPolls();
};

const isOpen = (targetId) => !targetId || openTargetId === undefined || openTargetId === targetId;

const never = () => new Promise(() => {});

const whileOnTarget = (promise, startedIn) => new Promise((resolve, reject) => {
  Promise.resolve(promise).then(
    (value) => { if (startedIn === targetEpoch) resolve(value); },
    (error) => { if (startedIn === targetEpoch) reject(error); }
  );
});

// fetch() for data of the active target. An answer that arrives after a switch never resolves, so
// the code behind it cannot write the old target's data into the new one or poll on.
// Do not use it where a caller must always get an answer, such as Wildfire or a Save button.
export const targetFetch = async (...args) => {
  const startedIn = targetEpoch;
  const response = await whileOnTarget(fetch(...args), startedIn);
  for (const read of ['json', 'text']) {
    const original = response?.[read];
    if (typeof original === 'function') {
      response[read] = () => whileOnTarget(original.call(response), startedIn);
    }
  }
  return response;
};

// targetFetch() for a caller that knows whose data it asks for. Code that still runs for a target that is
// no longer open sends nothing and never continues.
export const fetchForTarget = (targetId, ...args) => (isOpen(targetId) ? targetFetch(...args) : never());

const FIRST_RETRY_MS = 2000;
const LONGEST_RETRY_MS = 30000;
export const retryDelay = (failures) => Math.min(FIRST_RETRY_MS * 2 ** (failures - 1), LONGEST_RETRY_MS);

// 4xx is an answer: this run or target is gone, or not ours. Anything else can work on the next try.
export const isRefusal = (status) => status >= 400 && status < 500 && status !== 408 && status !== 429;

// The server's own sentence, from a JSON or a plain text answer. A proxy answers with a page, which says nothing.
export const readReason = async (response) => {
  const text = String((await Promise.resolve(response.text?.()).catch(() => '')) || '').trim();
  try {
    const body = JSON.parse(text);
    return body?.message || body?.error || '';
  } catch {
    return text.startsWith('<') ? '' : text.slice(0, 240);
  }
};

// Throws the server's reason unless it accepted the request.
export const throwIfRefused = async (response) => {
  if (response.ok) return;
  const reason = await readReason(response);
  throw Object.assign(new Error(reason || `The server answered ${response.status}.`), { status: response.status });
};

/**
 * Polls one card.
 *
 * `step(get)` reads what it needs with `get(url)`, publishes it, and returns the delay in ms until the next
 * poll, or nothing when the run is over. A network error or 5xx keeps what is on screen and tries again,
 * waiting longer each time. Only an answer from the server may change or clear the card.
 *
 * `card` names what the poll writes to; the setter of the card's running flag will do. A second poll for the
 * same card replaces the first, so refreshing a card never adds a second chain of timers.
 *
 * `onRefused(error)` runs when the server refuses with a 4xx, which ends the poll; `onRetry(error)` after each
 * failed read that is tried again.
 */
export const pollScan = async (card, targetId, step, { onRefused, onRetry } = {}) => {
  if (!isOpen(targetId)) return;
  const run = {};
  polls.set(card, run);
  const isCurrent = () => polls.get(card) === run;
  // Ends the step of a replaced poll before it can publish an older answer over a newer one.
  const whileCurrent = async (promise) => {
    const value = await promise;
    if (!isCurrent()) throw new Error('replaced by a newer poll');
    return value;
  };
  const get = async (url) => {
    const response = await whileCurrent(targetFetch(url));
    await whileCurrent(throwIfRefused(response));
    return whileCurrent(response.json());
  };

  let failures = 0;
  const tick = async () => {
    if (!isCurrent()) return;
    let wait;
    try {
      wait = await step(get);
      failures = 0;
    } catch (error) {
      if (!isCurrent()) return;
      if (isRefusal(error.status)) {
        onRefused?.(error);
        return;
      }
      console.error('Scan status could not be read, trying again:', error);
      onRetry?.(error);
      failures += 1;
      wait = retryDelay(failures);
    }
    if (typeof wait === 'number' && isCurrent()) pollTimeout(tick, wait);
  };
  await tick();
};

// Exposed for debugging / verification (the live-timer count should stay bounded, not grow per
// target switch).
export const getPendingScanPollCount = () => timers.size;
