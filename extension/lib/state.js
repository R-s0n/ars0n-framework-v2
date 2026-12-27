// Session state and the durable capture queue.
//
// Everything lives in chrome.storage.session so it survives the browser terminating the MV3
// service worker. Module-level values are a cache, never the source of truth.
//
// The queue doubles as the merge buffer. A capture is enqueued immediately (so it is durable the
// moment it exists) but carries a `_mergeUntil` deadline; while that deadline is in the future,
// records arriving from another capture source for the same request merge into it instead of
// creating a duplicate row. The flush only ships entries whose deadline has passed.

export const STATE_KEY = 'crawlState';
export const QUEUE_KEY = 'crawlQueue';
// The scope-target id that OWNS the captures currently in QUEUE_KEY. A stop/abandon leaves the queue
// in place (it may hold un-flushed captures); startCaptureSession re-flushes it when the next
// session is for this same owner, and only then discards it when the owner differs. This is what
// makes an abandoned-session 409 or an offline stop non-destructive instead of silently wiping the
// tail of a recording.
export const QUEUE_OWNER_KEY = 'crawlQueueOwner';

export const MERGE_WINDOW_MS = 2500;
export const MAX_QUEUE_LENGTH = 5000;

// chrome.storage.session holds about 10 MB. Captures now carry request and response bodies, so the
// queue is bounded by bytes as well as by item count: a handful of large JSON responses would
// otherwise blow the quota, and a rejected write means the capture is lost entirely.
export const QUEUE_BYTE_LIMIT = 4 * 1024 * 1024;
// Past this, stop waiting for the debounce and ship immediately.
export const QUEUE_FLUSH_BYTES = 768 * 1024;

export function approximateSize(value) {
  try {
    return JSON.stringify(value).length;
  } catch (error) {
    return 0;
  }
}

// A globally unique id for one queue entry. crypto.randomUUID is present in the service worker and
// in modern Node (the .mjs tests); the fallback keeps this from throwing in any stripped context.
// The value doubles as the server row's primary key, so it must be a real UUID the server can parse.
export function newCaptureUid() {
  try {
    if (typeof crypto !== 'undefined' && crypto.randomUUID) return crypto.randomUUID();
  } catch (error) {
    /* fall through */
  }
  return 'xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx'.replace(/[xy]/g, (c) => {
    const r = Math.floor(Math.random() * 16);
    const v = c === 'x' ? r : (r & 0x3) | 0x8;
    return v.toString(16);
  });
}

// Sheds ONLY the bytes of a media body, keeping its digest and everything textual. This is the
// first thing to go when the queue is over budget: a media object is by far the largest thing in
// it, and a JSON response naming another user's records is worth more per byte than a sprite.
//
// The digest survives, and that is the narrow thing a hash alone is worth, worth saying out loud:
// it cannot show the operator the photo, but it still proves two responses were byte identical,
// which is how you show that user B's endpoint returned user A's avatar. The framework marks such
// a row as pointing at bytes it does not hold, so nobody mistakes it for a stored body.
export function shedBlobBytes(capture) {
  if (!capture.responseBodyBlob || !capture.responseBodyBlob.base64) return capture;
  return {
    ...capture,
    responseBodyBlob: { ...capture.responseBodyBlob, base64: '' },
  };
}

// Strips the bodies from a capture while keeping everything that identifies it. Used when the queue
// is over budget: an endpoint recorded without its body is still worth far more than no record.
// A media body loses its bytes here too, but keeps its digest, as shedBlobBytes explains.
export function shedBodies(capture) {
  const hasBlobBytes = Boolean(capture.responseBodyBlob && capture.responseBodyBlob.base64);
  if (!capture.postData && !capture.responseBody && !hasBlobBytes) return capture;
  const shed = {
    ...capture,
    postData: '',
    responseBody: '',
    requestBodyTruncated: Boolean(capture.postData) || capture.requestBodyTruncated,
    responseBodyTruncated: Boolean(capture.responseBody) || capture.responseBodyTruncated,
  };
  if (hasBlobBytes) {
    shed.responseBodyBlob = { ...capture.responseBodyBlob, base64: '' };
  }
  return shed;
}

export const EMPTY_STATE = {
  active: false,
  sessionId: null,
  scopeTargetId: null,
  targetUrl: null,
  scopeHosts: [],
  // Hosts classified as auth hosts for this target: recorded so the session they mint can be
  // refreshed, but never scanned. shouldCapture rescues a request to one of these even when it is
  // out of scope. Loaded from the server at session start and updated live when the operator
  // classifies one from the popup.
  authHosts: [],
  // Authored scope rules for this target, parsed. When non-empty these are the WHOLE boundary and
  // scopeHosts is not consulted, so a deny cannot be overridden by the host list.
  scopeRules: [],
  // Set only when a rule the framework accepted could not be parsed here, which means the two
  // evaluators disagree. Surfaced in the popup because recording by a different boundary than the
  // scanners enforce must never be a console-only fact.
  scopeRulesError: null,
  settings: null,
  apiBase: 'http://localhost/api',
  startedAt: null,
  lastHeartbeatAt: null,
  // When the last capture was enqueued. Read by the abandoned-session recovery to decide whether the
  // operator is still actively recording (a spurious drop worth auto-resuming) or has moved on.
  lastCaptureAt: null,
  // Consecutive guarded auto-reopens since the last healthy flush/heartbeat. Bounds silent restarts.
  reopenAttempts: 0,
  lastError: null,
  // The framework refuses this extension's token, so nothing is being stored until it is paired again.
  pairAgain: false,
  deepCapture: { enabled: false, attachedTabs: [], errors: [] },
  // Hosts seen but rejected by the scope filter, with a hit count. Surfaced in the popup so a
  // cross-domain API is a visible, one-click fix rather than silent data loss.
  observedOutOfScope: {},
  stats: {
    requestCount: 0,
    endpointCount: 0,
    queuedCount: 0,
    failedCount: 0,
    bodiesShed: 0,
    withResponseBody: 0,
  },
};

let stateCache = null;
let stateLoad = null;
let writeChain = Promise.resolve();

export async function getState() {
  if (stateCache) return stateCache;
  if (!stateLoad) {
    stateLoad = chrome.storage.session
      .get([STATE_KEY])
      .then((stored) => {
        stateCache = mergeDefaults(stored[STATE_KEY]);
        return stateCache;
      })
      .catch(() => {
        stateCache = { ...EMPTY_STATE };
        return stateCache;
      })
      .finally(() => {
        stateLoad = null;
      });
  }
  return stateLoad;
}

function mergeDefaults(stored) {
  const base = { ...EMPTY_STATE, ...(stored || {}) };
  base.stats = { ...EMPTY_STATE.stats, ...(base.stats || {}) };
  base.deepCapture = { ...EMPTY_STATE.deepCapture, ...(base.deepCapture || {}) };
  base.observedOutOfScope = { ...(base.observedOutOfScope || {}) };
  return base;
}

// Every storage mutation runs through one chain so concurrent event handlers cannot interleave a
// read-modify-write and lose an update.
export function runExclusive(fn) {
  const next = writeChain.then(fn);
  writeChain = next.then(
    () => {},
    () => {}
  );
  return next;
}

export function updateState(patch) {
  return runExclusive(async () => {
    const current = await getState();
    stateCache = { ...current, ...patch };
    await chrome.storage.session.set({ [STATE_KEY]: stateCache });
    return stateCache;
  });
}

export function mutateStats(fn) {
  return runExclusive(async () => {
    const current = await getState();
    stateCache = { ...current, stats: fn(current.stats) };
    await chrome.storage.session.set({ [STATE_KEY]: stateCache });
    return stateCache;
  });
}

// Resets the SESSION state but, by default, PRESERVES the queue. Every path that used to wipe the
// queue here (a normal Stop, and the 404/409 abandonment handled from both runFlush and the
// heartbeat) was a silent-capture-loss bug: it deleted un-flushed captures while the log claimed to
// keep them. The queue now outlives the session and startCaptureSession is the single place that
// re-flushes it (same owner) or discards it (different owner). Pass { wipeQueue: true } only for a
// deliberate discard.
export function clearState(options) {
  const wipeQueue = !!(options && options.wipeQueue);
  return runExclusive(async () => {
    stateCache = { ...EMPTY_STATE };
    const patch = { [STATE_KEY]: stateCache };
    if (wipeQueue) {
      patch[QUEUE_KEY] = [];
      patch[QUEUE_OWNER_KEY] = null;
    }
    await chrome.storage.session.set(patch);
    return stateCache;
  });
}

export async function getQueueOwner() {
  try {
    const got = await chrome.storage.session.get([QUEUE_OWNER_KEY]);
    return got[QUEUE_OWNER_KEY] || null;
  } catch (error) {
    return null;
  }
}

export async function setQueueOwner(scopeTargetId) {
  await chrome.storage.session.set({ [QUEUE_OWNER_KEY]: scopeTargetId || null });
}

export function setState(next) {
  return runExclusive(async () => {
    stateCache = mergeDefaults(next);
    await chrome.storage.session.set({ [STATE_KEY]: stateCache });
    return stateCache;
  });
}

// Atomic compare-and-set for the abandoned-session reopen. Commits `patch` ONLY if the session being
// reopened is STILL the current, active one. Runs inside the same write chain as clearState/updateState,
// so a deliberate Stop (which sets active:false / sessionId:null) that lands during the reopen's awaits
// is observed here and the reopen bails instead of clobbering it back to active - the silent-resurrection
// guard. A superseding reopen (different sessionId) is caught the same way. Returns true if committed.
export function commitReopenState(expectedSessionId, patch) {
  return runExclusive(async () => {
    const current = await getState();
    if (!current.active || current.sessionId !== expectedSessionId) return false;
    stateCache = { ...current, ...patch };
    await chrome.storage.session.set({ [STATE_KEY]: stateCache });
    return true;
  });
}

/* ------------------------------------------------------------------ out-of-scope observation */

export const OBSERVED_HOST_LIMIT = 60;
export const OBSERVED_HOST_KEEP = 40;

// Key order is first-seen order and must stay that way. The popup renders this map as a list with
// an Add button per row; ordering it by hit count meant rows reshuffled every time a count ticked
// and the button moved out from under the pointer. Trimming picks *which* hosts to keep by count,
// then rebuilds the map in the original order so surviving rows never move.
export function trimObservedHosts(observed) {
  const keys = Object.keys(observed);
  if (keys.length <= OBSERVED_HOST_LIMIT) return observed;

  const keep = new Set(
    [...keys].sort((a, b) => observed[b] - observed[a]).slice(0, OBSERVED_HOST_KEEP)
  );

  const trimmed = {};
  keys.forEach((key) => {
    if (keep.has(key)) trimmed[key] = observed[key];
  });
  return trimmed;
}

// Folds a batch of [host, count] pairs into the observed-out-of-scope tally. Capped so a page full
// of third-party beacons cannot grow state without bound; the most-seen hosts are the ones worth
// showing, because those are the ones likely to be the app's own API.
export function noteOutOfScopeHost(entries) {
  return runExclusive(async () => {
    const current = await getState();
    if (!current.active) return current;

    const observed = { ...current.observedOutOfScope };
    entries.forEach(([host, count]) => {
      observed[host] = (observed[host] || 0) + count;
    });

    stateCache = { ...current, observedOutOfScope: trimObservedHosts(observed) };

    await chrome.storage.session.set({ [STATE_KEY]: stateCache });
    return stateCache;
  });
}

/* ------------------------------------------------------------------ queue */

async function readQueue() {
  const stored = await chrome.storage.session.get([QUEUE_KEY]);
  return stored[QUEUE_KEY] || [];
}

// A media capture has a body: its bytes are in the blob, not in responseBody. The popup's body
// counter reads this, and a counter that calls a stored photo "no body" is a counter that lies.
function hasResponseBody(capture) {
  if (!capture) return false;
  return Boolean(capture.responseBody) ||
    Boolean(capture.responseBodyBlob && (capture.responseBodyBlob.base64 || capture.responseBodyBlob.sha256));
}

// Adds a capture, or merges it into a recent entry describing the same request. `patch` fields
// only overwrite when the incoming source has better information, which is why bodies are applied
// with the "first non-empty wins, higher-precedence source overrides" rule below.
export function enqueueOrMerge(capture, sourcePrecedence) {
  return runExclusive(async () => {
    const current = await getState();
    if (!current.active) return { merged: false, queueLength: 0 };

    const queue = await readQueue();
    const now = Date.now();

    let merged = false;
    let gainedResponseBody = false;

    for (let i = queue.length - 1; i >= 0; i--) {
      const entry = queue[i];
      if (entry._mergeKey !== capture._mergeKey) continue;
      if (entry._mergeUntil <= now) break; // older entries are already sealed
      if ((entry.sources || []).includes(capture.sources[0])) continue;

      const before = hasResponseBody(entry);
      queue[i] = mergeCaptures(entry, capture, sourcePrecedence);
      gainedResponseBody = !before && hasResponseBody(queue[i]);
      merged = true;
      break;
    }

    if (!merged) {
      // captureUid is the entry's stable identity, minted once here when the entry is created (a
      // merge keeps the existing entry's uid, so all sources of one request share it). It is
      // persisted with the queue and uploaded, so: the flush drops exactly the entries it uploaded
      // by uid (never by position, which a concurrent front-eviction can shift under it), and the
      // server dedupes a re-POSTed entry on its primary key instead of inserting a duplicate row.
      queue.push({ ...capture, _mergeUntil: now + MERGE_WINDOW_MS, captureUid: capture.captureUid || newCaptureUid() });
      gainedResponseBody = hasResponseBody(capture);
    }

    let dropped = 0;
    if (queue.length > MAX_QUEUE_LENGTH) {
      dropped = queue.length - MAX_QUEUE_LENGTH;
      queue.splice(0, dropped);
    }

    // Bring the queue under the byte budget by shedding bodies from the oldest entries first, and
    // only dropping whole records if that is not enough. Losing a body is recoverable; losing the
    // fact that an endpoint exists is not.
    // The budget is enforced by adjusting a RUNNING total by each entry's own size delta, not by
    // re-stringifying the whole queue on every shed step. The old code called approximateSize(queue)
    // (a full JSON.stringify of up to QUEUE_BYTE_LIMIT bytes) once per loop iteration, so shedding K
    // entries near the cap cost O(K x queue-bytes). Replacing one entry changes JSON.stringify(queue)
    // by exactly (newEntrySize - oldEntrySize) since the separators are unchanged, so the running
    // total stays exact; a shift also removes one separator comma.
    let bytes = approximateSize(queue);
    let shed = 0;
    // Media bytes go first, oldest first: one 2 MB image would otherwise push out the text bodies
    // of dozens of API responses, which is the wrong way round. The digest survives either way.
    for (let i = 0; i < queue.length && bytes > QUEUE_BYTE_LIMIT; i++) {
      if (!queue[i].responseBodyBlob || !queue[i].responseBodyBlob.base64) continue;
      const before = approximateSize(queue[i]);
      queue[i] = shedBlobBytes(queue[i]);
      bytes -= before - approximateSize(queue[i]);
      shed++;
    }
    for (let i = 0; i < queue.length && bytes > QUEUE_BYTE_LIMIT; i++) {
      if (!queue[i].postData && !queue[i].responseBody) continue;
      const before = approximateSize(queue[i]);
      queue[i] = shedBodies(queue[i]);
      bytes -= before - approximateSize(queue[i]);
      shed++;
    }
    while (queue.length > 1 && bytes > QUEUE_BYTE_LIMIT) {
      // Subtract the entry AND the separator comma so the running total cannot over-count and drop
      // one more record than the budget requires.
      bytes -= approximateSize(queue[0]) + 1;
      queue.shift();
      dropped++;
    }

    const written = await writeQueueSafely(queue);
    if (!written.ok) {
      // The write was rejected anyway (quota, most likely). Keep only the newest records rather
      // than letting the whole queue, and this capture with it, disappear.
      const salvage = queue.slice(-25).map(shedBodies);
      dropped += queue.length - salvage.length;
      const retry = await writeQueueSafely(salvage);
      if (!retry.ok) {
        await chrome.storage.session.set({ [QUEUE_KEY]: [] }).catch(() => {});
        dropped += salvage.length;
      }
    }

    const state = await getState();
    stateCache = {
      ...state,
      // Stamped on every captured request (merge or not) so the abandoned-session recovery can tell
      // an actively-recording operator from one who has stopped browsing.
      lastCaptureAt: now,
      stats: {
        ...state.stats,
        requestCount: merged ? state.stats.requestCount : state.stats.requestCount + 1,
        queuedCount: queue.length,
        failedCount: state.stats.failedCount + dropped,
        bodiesShed: (state.stats.bodiesShed || 0) + shed,
        withResponseBody: state.stats.withResponseBody + (gainedResponseBody ? 1 : 0),
      },
    };
    await chrome.storage.session.set({ [STATE_KEY]: stateCache }).catch(() => {});

    return { merged, queueLength: queue.length, bytes };
  });
}

async function writeQueueSafely(queue) {
  try {
    await chrome.storage.session.set({ [QUEUE_KEY]: queue });
    return { ok: true };
  } catch (error) {
    console.warn('[MANUAL-CRAWL] Queue write rejected:', error && error.message);
    return { ok: false, error };
  }
}

function isEmptyValue(value) {
  if (value === undefined || value === null || value === '') return true;
  if (typeof value === 'object' && !Object.keys(value).length) return true;
  return false;
}

// Merges two records describing the same request. Non-empty always beats empty; when both sides
// have a value the higher-precedence source wins (debugger > hook > webrequest).
export function mergeCaptures(existing, incoming, sourcePrecedence) {
  const rank = (source) => sourcePrecedence.indexOf(source);
  const existingRank = Math.max(-1, ...(existing.sources || []).map(rank));
  const incomingRank = Math.max(-1, ...(incoming.sources || []).map(rank));
  const incomingWins = incomingRank > existingRank;

  const pick = (a, b) => {
    if (isEmptyValue(a) && isEmptyValue(b)) return a;
    if (isEmptyValue(a)) return b;
    if (isEmptyValue(b)) return a;
    return incomingWins ? b : a;
  };

  // Union of both header maps; the higher-precedence source wins on a conflicting name.
  const unionHeaders = (a, b) =>
    incomingWins ? { ...(a || {}), ...(b || {}) } : { ...(b || {}), ...(a || {}) };

  return {
    _mergeKey: existing._mergeKey,
    _mergeUntil: existing._mergeUntil,
    // Keep the existing entry's identity. Without this the merged entry would lose its captureUid
    // and the flush could neither drop it by uid after upload (so it would re-upload every flush)
    // nor let the server dedupe it.
    captureUid: existing.captureUid,
    sources: Array.from(new Set([...(existing.sources || []), ...(incoming.sources || [])])),
    url: existing.url,
    method: existing.method,
    timestamp: existing.timestamp,
    // Any non-zero status beats zero: an aborted webRequest record has none, but the page hook or
    // the debugger may still have observed the real response.
    statusCode: existing.statusCode || incoming.statusCode || 0,
    headers: unionHeaders(existing.headers, incoming.headers),
    responseHeaders: unionHeaders(existing.responseHeaders, incoming.responseHeaders),
    postData: pick(existing.postData, incoming.postData),
    responseBody: pick(existing.responseBody, incoming.responseBody),
    postParams: pick(existing.postParams, incoming.postParams),
    getParams: pick(existing.getParams, incoming.getParams),
    bodyType: pick(existing.bodyType, incoming.bodyType),
    mimeType: pick(existing.mimeType, incoming.mimeType) || 'unknown',
    endpoint: pick(existing.endpoint, incoming.endpoint),
    graphqlOperation: pick(existing.graphqlOperation, incoming.graphqlOperation),
    resourceType: pick(existing.resourceType, incoming.resourceType),
    initiator: pick(existing.initiator, incoming.initiator),
    tabId:
      existing.tabId !== null && existing.tabId !== undefined && existing.tabId !== -1
        ? existing.tabId
        : incoming.tabId,
    redirectChain: (existing.redirectChain || []).length
      ? existing.redirectChain
      : incoming.redirectChain || [],
    error: pick(existing.error, incoming.error),
    durationMs: existing.durationMs || incoming.durationMs || 0,
    requestBodyTruncated: Boolean(existing.requestBodyTruncated || incoming.requestBodyTruncated),
    responseBodyTruncated: Boolean(existing.responseBodyTruncated || incoming.responseBodyTruncated),
    responseBodyBlob: pickBlob(existing.responseBodyBlob, incoming.responseBodyBlob, incomingWins),
  };
}

// A blob carrying bytes always beats one carrying only a digest, whatever the source ranking says.
// One side holding the photo and the other holding only its name is not a conflict to settle by
// precedence: the bytes are the evidence.
function pickBlob(existing, incoming, incomingWins) {
  const hasBytes = (blob) => Boolean(blob && blob.base64);
  if (hasBytes(existing) && !hasBytes(incoming)) return existing;
  if (hasBytes(incoming) && !hasBytes(existing)) return incoming;
  if (!existing) return incoming;
  if (!incoming) return existing;
  return incomingWins ? incoming : existing;
}

// Returns the leading run of entries whose merge window has closed, bounded by both a count and a
// byte budget. The queue is append-only with a constant window, so it is already ordered by
// deadline and a prefix is always correct.
//
// The byte budget matters: forty captures each carrying a large response body is a multi-megabyte
// upload that stalls or times out, and a failed batch used to be discarded outright.
export function takeReady(queue, now, limit, byteLimit) {
  const ready = [];
  let bytes = 0;
  for (const entry of queue) {
    if (entry._mergeUntil > now) break;
    const size = approximateSize(entry);
    // Always take at least one, so a single oversized capture cannot wedge the queue forever.
    if (ready.length > 0 && byteLimit && bytes + size > byteLimit) break;
    ready.push(entry);
    bytes += size;
    if (ready.length >= limit) break;
  }
  return ready;
}

export function stripInternal(capture) {
  const clean = { ...capture };
  delete clean._mergeKey;
  delete clean._mergeUntil;
  return clean;
}

export function withQueue(fn) {
  return runExclusive(async () => {
    const queue = await readQueue();
    const result = await fn(queue);
    return result;
  });
}

export async function persistQueue(queue) {
  await chrome.storage.session.set({ [QUEUE_KEY]: queue });
}

export async function loadQueue() {
  return readQueue();
}
