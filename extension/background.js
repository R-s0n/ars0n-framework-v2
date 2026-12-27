// Ars0n Framework manual crawl service worker.
//
// Three capture sources feed one durable queue:
//
//   webrequest  always on. Metadata, real headers (including cookies), status, redirects, errors.
//               Sees everything the browser sends, but never a body.
//   hook        always on. The page's own fetch/XHR/sendBeacon, with request and response bodies.
//               This is what makes a JavaScript-driven API surface visible at all.
//   debugger    opt-in. Everything else with bodies: navigations, subresources, form posts,
//               worker traffic. Costs the Chrome automation banner and conflicts with DevTools.
//
// Records from different sources describing the same request are merged in the queue rather than
// stored twice; see lib/state.js for the merge window.
//
// The controlling constraint remains that an MV3 service worker is terminated after roughly 30
// seconds of inactivity, so session state lives in chrome.storage.session and module-level values
// are only a cache.
//
// A second, unrelated session also lives in this worker: auth flow recording. It shares the
// webRequest event stream and nothing else. See the "auth flow recording" section near the bottom.

import {
  EMPTY_STATE,
  QUEUE_FLUSH_BYTES,
  approximateSize,
  getState,
  setState,
  updateState,
  mutateStats,
  clearState,
  runExclusive,
  enqueueOrMerge,
  noteOutOfScopeHost,
  takeReady,
  stripInternal,
  loadQueue,
  persistQueue,
  getQueueOwner,
  setQueueOwner,
  commitReopenState,
} from './lib/state.js';

import {
  normalizeTargetUrl,
  normalizeHostEntry,
  buildScopeHosts,
  hostInScope,
  isStaticMedia,
  buildEndpointName,
  deriveGraphQLOperation,
  lowerHeaderMap,
  headerValue,
  parseParams,
  parseQueryParams,
  truncateBody,
  isTextualMime,
  isMediaMime,
  base64ToBytes,
  buildMediaBlob,
  sha256Hex,
  MEDIA_BODY_MAX_BYTES,
  mergeKey,
  EXTRA_HOSTS_BY_TARGET_KEY,
  normalizeFormData,
  encodeFormBody,
  extractWebRequestBody,
} from './lib/scope.js';

import {
  normalizeAuthority,
  decide as decideScope,
  parseRule as parseScopeRule,
} from './lib/scoperules.js';

import {
  configureDeepCapture,
  syncAttachments,
  detachAll,
  detachFromTab,
} from './lib/deepcapture.js';

import {
  applyRequestBodyStage,
  applyRequestHeadersStage,
  closeRedirectHop,
  isBrowserRedirect,
  methodAfterRedirect,
  splitRedirectedHook,
  withoutFragment,
} from './lib/captureStages.js';

import {
  EXTENSION_TOKEN_KEY,
  EXTENSION_USER_KEY,
  ALLOW_INSECURE_HTTP_KEY,
  validateFrameworkUrl,
  isTrustedExtensionSender,
  requiresTrustedSender,
  isFrameworkPageSender,
  uploadRefusal,
  buildBearerHeaders,
} from './lib/auth.js';

// Restrict chrome.storage.session strictly to trusted extension contexts (service worker & popup),
// preventing compromised content scripts on target pages from reading queued captured cookies/tokens.
if (chrome.storage && chrome.storage.session && typeof chrome.storage.session.setAccessLevel === 'function') {
  chrome.storage.session.setAccessLevel({ accessLevel: 'TRUSTED_CONTEXTS' }).catch(() => {});
}

let cachedExtensionAuthToken = null;
async function getExtensionAuthToken() {
  if (cachedExtensionAuthToken !== null) return cachedExtensionAuthToken;
  try {
    const stored = await chrome.storage.local.get([EXTENSION_TOKEN_KEY]);
    cachedExtensionAuthToken = String(stored[EXTENSION_TOKEN_KEY] || '').trim();
  } catch {
    cachedExtensionAuthToken = '';
  }
  return cachedExtensionAuthToken;
}

function setCachedExtensionAuthToken(token) {
  cachedExtensionAuthToken = String(token || '').trim();
}

if (chrome.storage && chrome.storage.onChanged) {
  chrome.storage.onChanged.addListener((changes, areaName) => {
    if (areaName === 'local' && Object.prototype.hasOwnProperty.call(changes, EXTENSION_TOKEN_KEY)) {
      cachedExtensionAuthToken = String(changes[EXTENSION_TOKEN_KEY].newValue || '').trim();
      if (cachedExtensionAuthToken) void resumeUploads();
    }
  });
}

// After a refused token the queues wait. A new one sends what they hold.
async function resumeUploads() {
  crawlUploadHoldUntil = 0;
  authUploadHoldUntil = 0;
  const [crawl, auth] = await Promise.all([getState(), getAuthState()]);
  if (crawl.pairAgain) await updateState({ pairAgain: false, lastError: null });
  if (auth.pairAgain) await updateAuthState({ pairAgain: false, lastError: null });
  await applyBadge();
  scheduleFlush(0);
  scheduleAuthFlush(0);
}

const KEEPALIVE_ALARM = 'ars0n-crawl-keepalive';
// While the framework refuses uploads, nothing is sent before this time, or every captured request
// would bring another refused upload.
let crawlUploadHoldUntil = 0;
let authUploadHoldUntil = 0;
const FLUSH_BATCH_SIZE = 40;
// Cap a single upload so a batch of body-carrying captures stays a reasonable POST.
const FLUSH_BATCH_BYTES = 3 * 1024 * 1024;
const FLUSH_DEBOUNCE_MS = 1200;
// How long to wait before retrying a batch the framework could not take for a transient reason
// (too large, or a 5xx). Long enough not to hammer a restarting API, short enough that a recording
// does not sit on unflushed captures.
const FLUSH_RETRY_MS = 10000;
const HEARTBEAT_INTERVAL_MS = 20000;
const PENDING_TTL_MS = 120000;
// Guarded auto-resume of a session the framework abandoned (a 404/409 after a >=90s heartbeat gap).
// A reopen fires only when a capture was recorded within this window (the operator is plainly still
// recording, so the drop was spurious, not a deliberate stop via the results modal), and at most
// this many times before an intervening healthy flush/heartbeat resets the budget. Kept short and
// small on purpose: a wrong reopen must be rare and self-limiting.
const RECENT_ACTIVITY_MS = 60000;
const MAX_REOPEN_ATTEMPTS = 2;
// A session counts as a live concurrent recording (so a second Start is refused rather than left to
// collide and wedge the shared worker) only while its heartbeat is recent. A stale one left by a dead
// worker is not, so a normal restart still proceeds. Matches the server's own staleness window.
const ALREADY_RECORDING_STALE_MS = 90000;
// 2 MB per body. This used to be 128 KB, which is smaller than the JSON a paginated admin or
// export endpoint answers with, so the single response most worth keeping was the one clipped.
// chrome.storage.session is a ~10 MB budget shared by the whole queue, and that budget is still
// enforced, but by the queue's own byte limit, which sheds and flags rather than silently clipping:
// QUEUE_FLUSH_BYTES ships a batch at 768 KB, so a body this size is uploaded almost immediately
// instead of sitting in storage.
const DEFAULT_MAX_BODY_BYTES = 2 * 1024 * 1024;
const DEFAULT_FRAMEWORK_URL = 'http://localhost';

// Later entries win when two sources disagree about the same field.
const SOURCE_PRECEDENCE = ['webrequest', 'hook', 'debugger'];

let flushTimer = null;
let flushInFlight = null;
// The absolute time the pending flushTimer is set to fire, so scheduleFlush can tell whether a new
// request is SOONER than the one already scheduled.
let flushScheduledAt = 0;

// In-flight webRequest records being assembled across event stages. Deliberately in-memory: they
// are short-lived, and every stage can reconstruct a usable record on its own if an earlier stage
// was missed during a worker cold start.
const pending = new Map();

// Hosts rejected by the scope filter, counted in memory and folded into persisted state on a timer.
// Writing storage on every rejected request would mean a storage write per third-party beacon on
// an ad-heavy page.
const outOfScopeBuffer = new Map();
let outOfScopeFlushTimer = null;

function noteOutOfScope(hostname) {
  outOfScopeBuffer.set(hostname, (outOfScopeBuffer.get(hostname) || 0) + 1);
  if (outOfScopeFlushTimer) return;
  outOfScopeFlushTimer = setTimeout(() => {
    outOfScopeFlushTimer = null;
    void flushOutOfScope();
  }, 3000);
}

async function flushOutOfScope() {
  if (outOfScopeBuffer.size === 0) return;
  const batch = Array.from(outOfScopeBuffer.entries());
  outOfScopeBuffer.clear();
  await noteOutOfScopeHost(batch);
}

/* ------------------------------------------------------------------ capture config */

function maxBodyBytes(state) {
  const configured = state.settings && state.settings.maxBodyBytes;
  return typeof configured === 'number' && configured > 0 ? configured : DEFAULT_MAX_BODY_BYTES;
}

function captureResponseBodies(state) {
  return !(state.settings && state.settings.captureResponseBodies === false);
}

// Rendered media (image, video, audio, font) has no text form, so its bytes are stored content
// addressed rather than not at all. On by default: an IDOR that returns another user's uploaded
// photo cannot be proved from a capture table that threw the photo away.
function captureMediaBodies(state) {
  return !(state.settings && state.settings.captureMediaBodies === false);
}

function maxMediaBytes(state) {
  const configured = state.settings && state.settings.maxMediaBytes;
  return typeof configured === 'number' && configured > 0 ? configured : MEDIA_BODY_MAX_BYTES;
}

// Whether anything on a host can be in scope. A rule about a path says nothing against the rest of the host.
function hostStaysInScope(state, host) {
  const scopeHosts = state.scopeHosts || [];
  const rules = state.scopeRules || [];
  if (!rules.length) return hostInScope(host, scopeHosts);
  const aboutHosts = rules
    .filter((r) => !(r.effect === 'deny' && r.path))
    .map((r) => (r.path ? { ...r, path: '' } : r));
  return decideScope(aboutHosts, normalizeAuthority(host, 'https'),
    { boundary: (h) => hostInScope(h, scopeHosts) }).allowed;
}

// Shared predicate so all three sources agree on what is in scope.
//
// Two boundaries live here. Allow rules of this target take the place of the host list. Without one, the
// host list is the boundary, less what the deny rules shut out.
//
// This verdict is a local optimisation, never authorization. The server re-decides every capture at
// ingest with the same algorithm, so the worst a divergence here can do is record something the
// server then discards.
function shouldCapture(url, state) {
  const rules = state.scopeRules || [];
  const authHosts = state.authHosts || [];
  if (!state.active) return { capture: false };
  if (!rules.length && !state.scopeHosts.length && !authHosts.length) return { capture: false };

  let parsed;
  try {
    parsed = new URL(url);
  } catch (error) {
    return { capture: false };
  }

  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:' &&
      parsed.protocol !== 'ws:' && parsed.protocol !== 'wss:') {
    return { capture: false };
  }

  // Never record our own traffic to the framework API.
  try {
    if (parsed.origin === new URL(state.apiBase).origin) return { capture: false };
  } catch (error) {
    /* apiBase malformed; fall through */
  }

  if (rules.length) {
    const subject = normalizeAuthority(url);
    const boundary = (host) => hostInScope(host, state.scopeHosts || []);
    const verdict = decideScope(rules, subject, { boundary });
    if (!verdict.allowed) {
      // An auth host is RECORDED even when out of scope, so the session it mints can be refreshed.
      // This is passive capture, never attack traffic, and the server keeps it out of every scan.
      // Two ways a host is an auth host: an auth-effect scope RULE (verdict.auth) or the per-host
      // auth_host flag (the authHosts list). A deny is never rescued: verdict.auth is false under a
      // deny, and the authHosts branch guards on reason !== 'rule_deny'.
      if (verdict.auth || (verdict.reason !== 'rule_deny' && hostInScope(parsed.hostname, authHosts))) {
        return { capture: true, authHost: true };
      }
      // The popup offers this host to be added, which is no help when a rule shuts out only this path.
      if (hostStaysInScope(state, parsed.hostname)) return { capture: false };
      return { capture: false, outOfScopeHost: (subject ? subject.host : parsed.hostname).toLowerCase() };
    }
  } else if (!hostInScope(parsed.hostname, state.scopeHosts)) {
    // Same auth-host rescue on the host-list path: there is no explicit-deny concept here (a host is
    // simply not in the list), so a classified auth host is recorded.
    if (hostInScope(parsed.hostname, authHosts)) {
      return { capture: true, authHost: true };
    }
    return { capture: false, outOfScopeHost: parsed.hostname.toLowerCase() };
  }

  if (state.settings && !state.settings.captureStatic && isStaticMedia(parsed.pathname)) {
    return { capture: false };
  }

  return { capture: true };
}

/* ------------------------------------------------------------------ queue plumbing */

// Normalizes a record from any source into the shape the framework stores, then queues it.
async function submitCapture(raw, source) {
  const state = await getState();
  if (!state.active || !state.sessionId) return;

  const check = shouldCapture(raw.url, state);
  if (!check.capture) {
    if (check.outOfScopeHost) noteOutOfScope(check.outOfScopeHost);
    return;
  }

  const limit = maxBodyBytes(state);

  // The content type has to be resolved BEFORE the body is encoded. webRequest gives the parsed
  // form at onBeforeRequest, where no headers exist yet; by the time a capture is submitted,
  // onSendHeaders has run and the header is in hand, so this is the first place the right wire
  // format can be chosen. Encoding earlier is what recorded every form POST as JSON.
  const requestContentType = headerValue(raw.headers, 'content-type') || raw.bodyType || '';
  const responseContentType = headerValue(raw.responseHeaders, 'content-type') || raw.mimeType || '';

  const rawRequestBody = raw.formData
    ? encodeFormBody(raw.formData, requestContentType)
    : raw.postData || '';

  const requestBody = truncateBody(rawRequestBody, limit);
  const responseBody = truncateBody(raw.responseBody || '', limit);

  // The digest is computed HERE, in the service worker, and never in the page: crypto.subtle is
  // unavailable on an http page, and a body without a hash would then be a body without a home.
  // It is both the dedupe key and the identity of the bytes, and the framework recomputes it from
  // what arrives, so a wrong value is caught rather than trusted.
  const responseBodyBlob = await digestMediaBlob(raw.responseBodyBlob);

  const method = String(raw.method || 'GET').toUpperCase();
  const graphqlOperation = deriveGraphQLOperation(raw.url, requestBody.body);
  const endpoint = buildEndpointName(raw.url, method, requestBody.body);


  const capture = {
    _mergeKey: mergeKey(method, raw.url),
    sources: [source],
    url: raw.url,
    endpoint,
    method,
    statusCode: raw.statusCode || 0,
    headers: raw.headers || {},
    responseHeaders: raw.responseHeaders || {},
    postData: requestBody.body,
    requestBodyTruncated: Boolean(raw.requestBodyTruncated) || requestBody.truncated,
    responseBody: responseBody.body,
    responseBodyTruncated: Boolean(raw.responseBodyTruncated) || responseBody.truncated,
    responseBodyBlob,
    getParams: parseQueryParams(raw.url),
    // Taken from the structured form when there is one, rather than re-parsed out of the encoded
    // string. That is not just tidier: a body clipped at the size limit would otherwise clip the
    // PARAMETER LIST with it, and the parameter list is what attack vector discovery reads.
    postParams: raw.formData
      ? normalizeFormData(raw.formData)
      : parseParams(requestBody.body, requestContentType),
    bodyType: requestContentType,
    mimeType: responseContentType || 'unknown',
    graphqlOperation: graphqlOperation || '',
    resourceType: raw.resourceType || '',
    initiator: raw.initiator || '',
    redirectChain: raw.redirectChain || [],
    error: raw.error || '',
    durationMs: raw.durationMs || 0,
    tabId: raw.tabId === undefined ? null : raw.tabId,
    timestamp: new Date(raw.timestamp || Date.now()).toISOString(),
  };

  const result = await enqueueOrMerge(capture, SOURCE_PRECEDENCE).catch((error) => {
    console.error('[MANUAL-CRAWL] Failed to queue capture:', error);
    return null;
  });

  // Ship early when the queue is heavy rather than waiting out the debounce, so bodies spend as
  // little time as possible occupying the session-storage budget.
  scheduleFlush(result && result.bytes > QUEUE_FLUSH_BYTES ? 0 : undefined);

  // Keep the heartbeat fresh off real traffic; self-rate-limited, so this is a cheap no-op except
  // roughly once per HEARTBEAT_INTERVAL_MS.
  opportunisticHeartbeat();
}

// Digests already shipped to the framework in this worker's lifetime. A page load pulls the same
// logo, sprite and font on every navigation, so sending the bytes once per digest is the whole
// reason storing media is affordable at all. A digest only enters this set after the batch
// carrying its bytes came back ok, and leaves it again if the framework reports it does not hold
// them, so a lost batch costs one re-upload rather than a row pointing at nothing.
// Persisted so it survives an MV3 worker suspend. A module-level Set is wiped on every suspend, so
// after each idle gap the same media (a logo/sprite/font re-fetched on the next navigation) was
// re-uploaded in full. The set is only an optimization: forgetting a digest costs a cheap re-send
// (the server dedupes bytes by sha256), while wrongly remembering one the server dropped is the
// hazard, so missingBlobs are pruned from it BEFORE it is persisted.
const SHIPPED_BLOBS_KEY = 'crawlShippedBlobDigests';
const SHIPPED_BLOBS_MAX = 5000;
let shippedBlobDigests = new Set();

async function persistShippedBlobDigests() {
  try {
    if (shippedBlobDigests.size > SHIPPED_BLOBS_MAX) {
      // Set preserves insertion order, so keeping the tail keeps the most recently shipped digests.
      shippedBlobDigests = new Set(Array.from(shippedBlobDigests).slice(-SHIPPED_BLOBS_MAX));
    }
    await chrome.storage.session.set({ [SHIPPED_BLOBS_KEY]: Array.from(shippedBlobDigests) });
  } catch (error) {
    /* the set is an optimization; losing it only costs re-uploads */
  }
}

async function loadShippedBlobDigests() {
  try {
    const got = await chrome.storage.session.get([SHIPPED_BLOBS_KEY]);
    if (Array.isArray(got[SHIPPED_BLOBS_KEY])) shippedBlobDigests = new Set(got[SHIPPED_BLOBS_KEY]);
  } catch (error) {
    /* start empty; worst case is re-uploading a few bodies */
  }
}

async function digestMediaBlob(blob) {
  if (!blob || !blob.base64) return null;
  try {
    return { ...blob, sha256: await sha256Hex(base64ToBytes(blob.base64)) };
  } catch (error) {
    console.warn('[MANUAL-CRAWL] Could not digest a media body:', error);
    return null;
  }
}

// Drops the bytes from any blob the framework already holds, and from repeats inside this batch.
// Never mutates the queued capture: if the batch fails it is retried WITH the bytes.
function dedupeBlobsForUpload(captures) {
  const inThisBatch = new Set();
  return captures.map((capture) => {
    const blob = capture.responseBodyBlob;
    if (!blob || !blob.sha256 || !blob.base64) return capture;
    if (shippedBlobDigests.has(blob.sha256) || inThisBatch.has(blob.sha256)) {
      return { ...capture, responseBodyBlob: { ...blob, base64: '' } };
    }
    inThisBatch.add(blob.sha256);
    return capture;
  });
}

function noteBlobsShipped(captures) {
  captures.forEach((capture) => {
    const blob = capture.responseBodyBlob;
    if (blob && blob.sha256) shippedBlobDigests.add(blob.sha256);
  });
}

function scheduleFlush(delayMs) {
  // `delayMs === undefined` means "use the debounce"; an explicit 0 means "ship now". The old code
  // wrote `delayMs || FLUSH_DEBOUNCE_MS`, which turned the 0 fast-path (submitCapture asks for it
  // when the queue crosses QUEUE_FLUSH_BYTES) back into the full 1200ms, so the "ship early when the
  // queue is heavy" path never actually shipped early.
  const delay = delayMs === undefined ? FLUSH_DEBOUNCE_MS : delayMs;
  const targetAt = Date.now() + delay;
  if (flushTimer) {
    // A timer is already pending. Keep it unless this request is sooner (e.g. a 0ms ship-now while a
    // 1200ms debounce, or a 10s retry, is pending), otherwise the pending timer already covers it.
    if (targetAt >= flushScheduledAt) return;
    clearTimeout(flushTimer);
  }
  flushScheduledAt = targetAt;
  flushTimer = setTimeout(() => {
    flushTimer = null;
    void flushQueue();
  }, delay);
}

// Returns the in-flight flush when one is already running, so callers that need the queue drained
// (Stop, in particular) actually wait for it instead of returning early and losing the tail.
//
// The single-flight is self-healing. flushInFlight is the one thing that, if it ever stops settling,
// wedges the whole pipeline: every later flushQueue - including the 30s keepalive alarm's - returns
// the stuck promise and ships nothing, while the separate heartbeat keeps the session "active" so the
// queue just climbs (observed live: 0 captures flushed for minutes, heartbeat 6s, triggered by the
// bfcache port churn closing the content-script channel mid-flush). runFlush already guards each POST
// with an AbortController, but a hang anywhere else (a write-chain step that never resolves, a fetch
// edge the abort misses) would still strand it. This hard ceiling guarantees flushInFlight clears so
// the next tick starts a fresh attempt: a transient cause then recovers on its own, and a persistent
// one at least keeps retrying and surfaces its error instead of silently stalling forever.
const FLUSH_HARD_TIMEOUT_MS = 60000;
function flushQueue(options) {
  if (flushInFlight) return flushInFlight;
  let watchdog;
  flushInFlight = Promise.race([
    runFlush(options || {}),
    new Promise((resolve) => {
      watchdog = setTimeout(() => {
        console.warn('[MANUAL-CRAWL] flush watchdog fired; clearing a stuck single-flight so the next tick retries');
        resolve({ _flushTimedOut: true });
      }, FLUSH_HARD_TIMEOUT_MS);
    }),
  ]).finally(() => {
    clearTimeout(watchdog);
    flushInFlight = null;
  });
  return flushInFlight;
}

async function runFlush(options) {
  try {
    const state = await getState();
    if (!state.active || !state.sessionId) return;
    if (!options.force && Date.now() < crawlUploadHoldUntil) {
      scheduleFlush(crawlUploadHoldUntil - Date.now());
      return;
    }

    for (;;) {
      const queue = await loadQueue();
      if (queue.length === 0) break;

      // `force` ignores the merge window so Stop does not strand the last couple of seconds.
      const now = options.force ? Number.MAX_SAFE_INTEGER : Date.now();
      const batch = takeReady(queue, now, FLUSH_BATCH_SIZE, FLUSH_BATCH_BYTES);
      if (batch.length === 0) {
        // The head of the queue is still inside its merge window. Come back exactly when it opens
        // rather than waiting for the next keepalive tick, which would delay uploads by ~30s.
        const waitMs = Math.max(250, queue[0]._mergeUntil - Date.now() + 50);
        scheduleFlush(waitMs);
        break;
      }

      let result;
      try {
        result = await postJSON(`${state.apiBase}/manual-crawl/capture/batch`, {
          sessionId: state.sessionId,
          captures: dedupeBlobsForUpload(batch.map(stripInternal)),
        });
      } catch (error) {
        // A stalled upload that postJSON aborted, or a transient network drop. The batch is kept in
        // the queue (we do NOT dropFromQueue), and we reschedule our own retry rather than waiting
        // for the next capture or the 30s keepalive — without this an aborted/failed batch could sit
        // for up to 30s (or, before the timeout existed, appear wedged) after the framework recovers.
        const aborted = error && error.name === 'AbortError';
        await updateState({
          lastError: aborted
            ? 'Framework did not respond to a capture upload in time; the batch is kept and will be retried.'
            : 'Framework unreachable: ' + error.message,
        });
        scheduleFlush(FLUSH_RETRY_MS);
        break;
      }

      if (result.ok) {
        noteBlobsShipped(batch);
        // Digests the framework says it does not hold after all, so the next response carrying
        // those bytes ships them instead of assuming they are already there.
        (result.body.missingBlobs || []).forEach((digest) => shippedBlobDigests.delete(digest));
        await persistShippedBlobDigests();
        await dropFromQueue(batch.map((entry) => entry.captureUid));
        const rejected = result.body.rejected || 0;
        await mutateStats((stats) => ({
          ...stats,
          requestCount: result.body.requestCount ?? stats.requestCount,
          endpointCount: result.body.endpointCount ?? stats.endpointCount,
          failedCount: stats.failedCount + rejected,
        }));
        await updateState({
          lastError: rejected
            ? `${rejected} capture(s) could not be stored by the framework`
            : null,
          pairAgain: false,
          lastHeartbeatAt: Date.now(),
          // A healthy upload resets the auto-reopen budget: the streak that matters is CONSECUTIVE
          // reopens with no good round in between.
          reopenAttempts: 0,
        });
        if (state.pairAgain) await applyBadge();
        continue;
      }

      if (result.status === 404 || result.status === 409) {
        console.warn('[MANUAL-CRAWL] Session rejected by framework:', result.body);
        // The queue is kept, not dropped.
        //
        // A 409 means the framework has marked this session abandoned, which happens whenever the
        // heartbeat goes quiet: the machine slept, the MV3 worker was suspended past its alarm, or
        // somebody opened the results modal, which fires /manual-crawl/cleanup. None of those mean
        // the operator stopped browsing, and all of them used to end with every unflushed capture
        // being deleted here while the tooling said "Nothing that was captured is lost".
        //
        // Holding the queue costs a little storage and lets the next started session flush it.
        const kept = await loadQueue();
        console.warn(
          `[MANUAL-CRAWL] Keeping ${kept.length} unflushed capture(s); ` +
          'they will be sent on auto-resume or when a new recording session starts.');
        // Guarded auto-resume, else manual-resume fallback. Never drops the queue. Passing the
        // rejected sessionId lets a 409 for an already-superseded session skip a redundant reopen.
        await handleSessionAbandoned(result.body.message || 'Capture session is no longer active on the framework', state.sessionId);
        break;
      }

      const refusal = uploadRefusal(result.status);
      if (refusal) {
        console.warn('[MANUAL-CRAWL] Upload refused, keeping the batch:', result.status);
        await noteCrawlRefusal(refusal);
        scheduleFlush(refusal.retryMs);
        break;
      }

      // A 413 or a 5xx says the framework could not take this batch RIGHT NOW, not that the
      // captures are unstorable: a payload too large, a database hiccup, a restart mid-flush.
      // Dropping them here destroyed real captures for a transient reason, and the only trace was
      // a counter. The batch is kept and retried; the operator sees why it is stuck.
      if (result.status === 413 || result.status >= 500) {
        console.warn('[MANUAL-CRAWL] Batch not accepted, keeping it for retry:', result.status, result.body);
        await updateState({
          lastError: result.status === 413
            ? `Framework refused a ${Math.round(approximateSize(batch) / 1024)} KB batch as too large. ` +
              'The captures are kept and will be retried.'
            : `Framework error ${result.status} while storing ${batch.length} captures. ` +
              'They are kept and will be retried.',
        });
        scheduleFlush(FLUSH_RETRY_MS);
        break;
      }

      // Anything else is the framework saying this payload is malformed, which a retry cannot fix.
      console.error('[MANUAL-CRAWL] Batch rejected:', result.status, result.body);
      await dropFromQueue(batch.map((entry) => entry.captureUid));
      await mutateStats((stats) => ({
        ...stats,
        failedCount: stats.failedCount + batch.length,
      }));
      await updateState({
        lastError: `Framework rejected ${batch.length} captures (${result.status})`,
      });
    }
  } finally {
    void broadcastState();
  }
}

async function noteCrawlRefusal(refusal) {
  crawlUploadHoldUntil = Date.now() + refusal.retryMs;
  await updateState({ lastError: refusal.message, pairAgain: refusal.pairAgain });
  await applyBadge();
}

// Removes exactly the entries that were uploaded, matched by their stable captureUid, NOT by a
// positional count. The old slice(count) assumed the first `count` entries were still the batch,
// but enqueueOrMerge can evict from the FRONT (MAX_QUEUE_LENGTH splice / byte-budget shift) during
// the in-flight POST, so a positional drop could delete newer, never-uploaded captures. Matching by
// uid is immune to that shift, and tolerates an entry already gone (uploaded-then-evicted) by simply
// not finding it. Runs inside runExclusive so the read-filter-write cannot interleave with a
// concurrent enqueue.
async function dropFromQueue(uploadedUids) {
  const drop = new Set((uploadedUids || []).filter(Boolean));
  const remaining = await runExclusive(async () => {
    const queue = await loadQueue();
    const next = queue.filter((entry) => !drop.has(entry.captureUid));
    await persistQueue(next);
    return next;
  });
  await mutateStats((stats) => ({ ...stats, queuedCount: remaining.length }));
}

// Bounds a raw GET the way postJSON bounds its POST. Without it, a socket the framework accepts but
// never answers (backend busy on the same localhost origin, a half-open socket after sleep) leaves
// the await pending forever. fetchScopeRules is awaited on the synchronous Start path, so an
// unbounded stall there wedged Start entirely and pinned the worker alive to Chrome's ~5-min cap.
async function fetchWithTimeout(url, options, timeoutMs) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs || 8000);
  try {
    const token = await getExtensionAuthToken();
    const opts = { ...(options || {}), signal: controller.signal };
    opts.headers = buildBearerHeaders(token, opts.headers);
    return await fetch(url, opts);
  } finally {
    clearTimeout(timer);
  }
}

async function postJSON(url, payload, timeoutMs) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs || 20000);
  try {
    const token = await getExtensionAuthToken();
    const response = await fetch(url, {
      method: 'POST',
      headers: buildBearerHeaders(token, { 'Content-Type': 'application/json' }),
      body: JSON.stringify(payload),
      signal: controller.signal,
    });

    let body = {};
    try {
      body = await response.json();
    } catch (error) {
      if (error && error.name === 'AbortError') throw error;
      /* non-JSON error page */
    }

    return { ok: response.ok, status: response.status, body: body || {} };
  } finally {
    clearTimeout(timer);
  }
}

async function getJSON(url, timeoutMs) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs || 8000);
  try {
    const token = await getExtensionAuthToken();
    const res = await fetch(url, {
      headers: buildBearerHeaders(token, {}),
      signal: controller.signal,
    });
    let body = {};
    try {
      body = await res.json();
    } catch (error) {
      if (error && error.name === 'AbortError') throw error;
      /* non-JSON error page */
    }
    return { ok: res.ok, status: res.status, body: body || {} };
  } finally {
    clearTimeout(timer);
  }
}

/* ------------------------------------------------------------------ heartbeat */

// Fired opportunistically from the capture path so an actively-recording tab keeps its heartbeat
// fresh even when the 30s keepalive alarm is throttled or delayed (a background/hidden tab). It is
// naturally cheap: sendHeartbeat(false) short-circuits before any POST when the last beat is within
// HEARTBEAT_INTERVAL_MS, and the in-flight guard stops a burst of captures just past that window from
// firing several concurrent heartbeats. The alarm remains the floor for the zero-traffic idle case.
let heartbeatInFlight = false;
function opportunisticHeartbeat() {
  if (heartbeatInFlight) return;
  heartbeatInFlight = true;
  Promise.resolve()
    .then(() => sendHeartbeat(false))
    .catch(() => {})
    .finally(() => { heartbeatInFlight = false; });
}

async function sendHeartbeat(force) {
  const state = await getState();
  if (!state.active || !state.sessionId) return;

  const since = Date.now() - (state.lastHeartbeatAt || 0);
  if (!force && (since < HEARTBEAT_INTERVAL_MS || Date.now() < crawlUploadHoldUntil)) return;

  let result;
  try {
    result = await postJSON(`${state.apiBase}/manual-crawl/heartbeat`, {
      sessionId: state.sessionId,
      stats: state.stats,
      // So the framework can show which hosts were seen but not captured; the user is usually
      // looking at the results modal, not the extension popup.
      observedOutOfScope: state.observedOutOfScope || {},
    });
  } catch (error) {
    await updateState({ lastError: 'Framework unreachable: ' + error.message });
    return;
  }

  if (result.ok) {
    await mutateStats((stats) => ({
      ...stats,
      requestCount: result.body.requestCount ?? stats.requestCount,
      endpointCount: result.body.endpointCount ?? stats.endpointCount,
    }));
    await updateState({ lastHeartbeatAt: Date.now(), lastError: null, pairAgain: false, reopenAttempts: 0 });
    if (state.pairAgain) await applyBadge();
    void broadcastState();
    return;
  }

  const refusal = uploadRefusal(result.status);
  if (refusal) {
    await noteCrawlRefusal(refusal);
    void broadcastState();
    return;
  }

  if (result.status === 404 || result.status === 409) {
    // Guarded auto-resume, else manual-resume fallback (keeps the queue). See handleSessionAbandoned.
    // state.sessionId is the session the framework just rejected.
    await handleSessionAbandoned(result.body.message || 'Capture session is no longer active on the framework', state.sessionId);
  }
}

/* ------------------------------------------------------------------ session control */

// One writer for the toolbar badge. The crawl and the auth recorder are independent sessions and
// either can be running alone, so the badge is derived from both rather than each session writing
// it directly: stopping a crawl used to blank the badge, which would have hidden a recording that
// was still running.
async function applyBadge() {
  const [crawl, auth] = await Promise.all([getState(), getAuthState()]);
  const refused = (crawl.active && crawl.pairAgain) || (auth.active && auth.pairAgain);
  const text = refused ? 'PAIR' : crawl.active ? 'REC' : auth.active ? 'AUTH' : '';
  await chrome.action.setBadgeText({ text });
  if (text) await chrome.action.setBadgeBackgroundColor({ color: refused ? '#b35900' : '#dc3545' });
}

async function startCaptureSession(settings, frameworkUrl) {
  try {
    // One recording per browser PROFILE. Chrome runs the extension as a single shared (spanning)
    // service worker across a profile's normal and incognito windows, so a second Start here is not an
    // independent recorder: it collides with the live session in this one worker and wedges the flush
    // (the queue climbs while nothing ships, and the popup can stall on "Loading targets"). A genuinely
    // separate recorder lives in a DIFFERENT Chrome profile, which has its own worker and never reaches
    // this instance, so this guard never blocks the supported two-profile setup. A normal restart has
    // already Stopped (active=false) or the prior session has gone stale, so both of those still pass.
    const existing = await getState();
    const existingLive = existing && existing.active && existing.sessionId
      && existing.lastHeartbeatAt
      && (Date.now() - existing.lastHeartbeatAt) < ALREADY_RECORDING_STALE_MS;
    if (existingLive) {
      const where = existing.targetUrl ? ` for ${existing.targetUrl}` : '';
      console.warn('[MANUAL-CRAWL] Refused a second concurrent Start; already recording', existing.sessionId);
      return {
        success: false,
        alreadyRecording: true,
        error: `A recording is already active in this Chrome profile${where}. Chrome shares one `
          + `extension worker across a profile's normal and incognito windows, so only ONE recording `
          + `per profile is possible - a second Start would collide with the live one and stall the `
          + `capture queue. To record a SECOND account at the same time, open a separate Chrome profile `
          + `(not an incognito window) and load the extension there. To switch this profile to the other `
          + `account, click Stop first, then Start.`,
      };
    }

    const baseUrl = (frameworkUrl || DEFAULT_FRAMEWORK_URL).replace(/\/+$/, '');
    const apiBase = baseUrl + '/api';

    const targetUrlObj = normalizeTargetUrl(settings && settings.targetUrl);
    if (!targetUrlObj) {
      throw new Error(`Target "${settings && settings.targetUrl}" is not a usable URL`);
    }
    if (!settings.scopeTargetId) throw new Error('No scope target selected');

    const scopeHosts = buildScopeHosts(targetUrlObj, settings);
    // Rules are fetched before the session opens, so the very first request of a recording is
    // judged by the same boundary as the last one. Fetching after would leave a window in which the
    // host list alone decides, and on a target whose rules exist to NARROW that list, the window is
    // one where out-of-scope traffic gets recorded.
    const ruleLoad = await fetchScopeRules(apiBase, settings.scopeTargetId);
    const scopeRules = ruleLoad.rules;
    if (ruleLoad.error) console.error('[MANUAL-CRAWL]', ruleLoad.error);

    // Auth hosts the operator classified for this target, so the first request to one is rescued and
    // recorded rather than dropped. Fetched before the session opens, like the scope rules, so the
    // capturer starts enforcing the right boundary on request one.
    const authHosts = await fetchAuthHosts(apiBase, settings.scopeTargetId);
    if (authHosts.length) {
      console.log('[MANUAL-CRAWL] Auth hosts (recorded for refresh, never scanned):', authHosts);
    }
    if (scopeRules.length) {
      console.log('[MANUAL-CRAWL] Starting session. Scope rules in force:',
        scopeRules.map((r) => r.kind + ':' + r.value));
    } else {
      console.log('[MANUAL-CRAWL] Starting session. In-scope hosts:', scopeHosts);
    }

    const result = await postJSON(`${apiBase}/manual-crawl/start`, {
      targetUrl: targetUrlObj.origin,
      scopeTargetId: settings.scopeTargetId,
    });
    if (!result.ok) throw new Error(result.body.message || `Framework returned ${result.status}`);

    pending.clear();

    const newTarget = result.body.scopeTargetId || settings.scopeTargetId;
    // Re-flush, don't wipe. If the queue still holds captures owned by THIS target (a prior session
    // abandoned by the framework, or stopped while the framework was unreachable, left them
    // un-flushed), keep them: they ship under the new sessionId, and the server dedupes any that
    // already committed by captureUid. A queue owned by a DIFFERENT target is discarded. Done under
    // the lock so the keep/wipe decision cannot interleave with a queue write.
    const resumed = await runExclusive(async () => {
      const owner = await getQueueOwner();
      const queue = await loadQueue();
      if (owner === newTarget && queue.length) return queue.length;
      await persistQueue([]);
      return 0;
    });
    await setQueueOwner(newTarget);
    if (resumed) {
      console.log(`[MANUAL-CRAWL] Resuming ${resumed} unflushed capture(s) kept from a prior session on this target.`);
    }
    await setState({
      ...EMPTY_STATE,
      active: true,
      sessionId: result.body.sessionId,
      scopeTargetId: result.body.scopeTargetId || settings.scopeTargetId,
      targetUrl: targetUrlObj.origin,
      scopeHosts,
      scopeRules,
      scopeRulesError: ruleLoad.error,
      authHosts,
      settings,
      apiBase,
      startedAt: Date.now(),
      lastHeartbeatAt: Date.now(),
      deepCapture: { enabled: Boolean(settings.deepCapture), attachedTabs: [], errors: [] },
    });

    await chrome.alarms.create(KEEPALIVE_ALARM, { periodInMinutes: 0.5 });
    await applyBadge();

    if (settings.deepCapture) await refreshDeepCapture();
    await pushConfigToPages();
    void broadcastState();

    // Ship any captures resumed from the prior same-target session now that the new session is
    // active (they were kept, not wiped, above).
    if (resumed) scheduleFlush(0);

    console.log('[MANUAL-CRAWL] Session started:', result.body.sessionId);
    return { success: true, sessionId: result.body.sessionId, scopeHosts };
  } catch (error) {
    console.error('[MANUAL-CRAWL] Failed to start session:', error);
    await detachAll();
    await clearState();
    await applyBadge();
    await pushConfigToPages();
    void broadcastState();
    return { success: false, error: error.message };
  }
}

async function stopCaptureSession(options) {
  const opts = options || {};
  const state = await getState();
  const stats = { ...state.stats };

  try {
    if (state.active && state.sessionId) {
      if (opts.flushFirst !== false) {
        // Wait out any flush already running (it would otherwise swallow the force), then ship
        // everything, including records still inside their merge window.
        await flushQueue();
        await flushQueue({ force: true });
      }
      if (opts.notifyFramework !== false) {
        try {
          await postJSON(`${state.apiBase}/manual-crawl/stop`, { sessionId: state.sessionId, stats });
        } catch (error) {
          console.warn('[MANUAL-CRAWL] Could not notify framework of stop:', error.message);
        }
      }
    }
  } finally {
    await chrome.alarms.clear(KEEPALIVE_ALARM);
    await detachAll();
    pending.clear();
    await clearState();
    if (opts.reason) await updateState({ lastError: opts.reason });
    await applyBadge();
    await pushConfigToPages();
    void broadcastState();
  }

  console.log('[MANUAL-CRAWL] Session stopped. Final stats:', stats);
  return { success: true, stats, reason: opts.reason || null };
}

/* --------------------------------------------------------- abandoned-session recovery */

// A 404/409 from a flush or heartbeat means the framework marked THIS session abandoned - the
// heartbeat went quiet long enough (machine sleep, the MV3 worker suspended past its alarm, or the
// results modal firing /manual-crawl/cleanup). This used to tear the session down unconditionally,
// which then needed a manual Start to recover: the permanent-wedge half of the connection-loss bug.
//
// Recovery is GUARDED, not automatic-at-all-costs, because the opposite mistake is worse: silently
// resuming a recording the operator MEANT to end. An auto-reopen fires only when the operator is
// plainly still recording (a capture within RECENT_ACTIVITY_MS), the framework is actually reachable
// (a real 409, not a localhost hiccup a health check would also fail), and we have not already
// burned MAX_REOPEN_ATTEMPTS reopens without an intervening healthy flush/heartbeat. Anything short
// of that falls back to manual resume: the session is stopped, the queue is KEPT, and lastError
// tells the operator Start will resume and re-send it. A transient AbortError/unreachable never
// reaches here - that is runFlush/sendHeartbeat's own catch, which keeps the batch and retries
// without touching the session.
let abandonInFlight = false;
async function handleSessionAbandoned(reason, rejectedSessionId) {
  // One at a time: a flush and a heartbeat can both get a 409 in the same tick, and without this
  // they would race into two concurrent reopens (two new sessions).
  if (abandonInFlight) return;
  abandonInFlight = true;
  try {
    const state = await getState();
    if (!state.active) return;

    // A 409 for a session a PRIOR reopen already superseded: the current session is a different,
    // live one, so do not fire a second reopen - just flush any held captures under it.
    if (rejectedSessionId && state.sessionId !== rejectedSessionId) {
      scheduleFlush(0);
      return;
    }

    const recent = state.lastCaptureAt && Date.now() - state.lastCaptureAt < RECENT_ACTIVITY_MS;
    const attempts = state.reopenAttempts || 0;

    if (recent && attempts < MAX_REOPEN_ATTEMPTS && (await frameworkHealthy(state.apiBase))) {
      if (await reopenCaptureSession(state, attempts + 1)) return;
    }

    // Manual-resume fallback. stopCaptureSession keeps the queue (clearState preserves it) and its
    // owner, so a subsequent Start re-flushes it and the server dedupes by captureUid.
    const held = (state.stats && state.stats.queuedCount) || 0;
    const base = reason || 'Recording was dropped by the framework.';
    const heldMsg = held ? ` ${held} unflushed capture(s) are held.` : '';
    await stopCaptureSession({
      notifyFramework: false,
      flushFirst: false,
      reason: `${base}${heldMsg} Click Start to resume; held captures are re-sent and deduplicated.`,
    });
  } finally {
    abandonInFlight = false;
  }
}

// A short, bounded health probe. A real abandonment answers /health 200 (the framework is up, it
// just retired the session); a localhost stall or a down framework fails it, and then we do NOT
// auto-restart - the operator resumes deliberately once the framework is reachable again.
async function frameworkHealthy(apiBase) {
  try {
    const res = await fetchWithTimeout(`${apiBase}/health`, { method: 'GET' }, 5000);
    return res.ok;
  } catch (error) {
    return false;
  }
}

// Re-opens an abandoned session in place: a fresh sessionId for the SAME target, with the kept queue
// re-flushed under it. Never wipes the queue. Returns false on any failure so the caller falls back
// to manual resume.
async function reopenCaptureSession(prevState, attemptNumber) {
  try {
    const result = await postJSON(`${prevState.apiBase}/manual-crawl/start`, {
      targetUrl: prevState.targetUrl,
      scopeTargetId: prevState.scopeTargetId,
    });
    if (!result.ok || !result.body.sessionId) return false;

    const newSessionId = result.body.sessionId;
    const newTarget = result.body.scopeTargetId || prevState.scopeTargetId;

    // Commit ONLY if the abandoned session is still the current, active one. The health probe and the
    // start POST above are awaits during which a deliberate Stop (or a superseding reopen) can land;
    // this compare-and-set - serialised on the same write chain as clearState - then bails instead of
    // silently reactivating a session the operator ended. The visible notice means even a CORRECT
    // auto-resume is not signalled only by the REC badge.
    const committed = await commitReopenState(prevState.sessionId, {
      active: true,
      sessionId: newSessionId,
      scopeTargetId: newTarget,
      reopenAttempts: attemptNumber,
      lastHeartbeatAt: Date.now(),
      lastError: 'Recording auto-resumed after a dropped connection. Click Stop if you meant to end it.',
    });

    if (!committed) {
      // The operator stopped (or another reopen won) while we were awaiting. The session we just
      // created on the framework is an orphan: end it best-effort so it is not left live (the server
      // also reaps a session after ~90s without a heartbeat). Do NOT re-arm the alarm/badge/hooks.
      try {
        await postJSON(`${prevState.apiBase}/manual-crawl/stop`, { sessionId: newSessionId, stats: {} });
      } catch (error) {
        /* best effort */
      }
      console.log('[MANUAL-CRAWL] Reopen aborted: session was stopped or changed mid-reopen; orphan session ended.');
      return false;
    }

    await setQueueOwner(newTarget);
    await chrome.alarms.create(KEEPALIVE_ALARM, { periodInMinutes: 0.5 });
    await applyBadge();
    await pushConfigToPages();
    void broadcastState();
    // Ship whatever the abandoned session left unflushed, now, under the new session.
    scheduleFlush(0);
    console.log(`[MANUAL-CRAWL] Auto-resumed abandoned session as ${newSessionId} (reopen attempt ${attemptNumber}).`);
    return true;
  } catch (error) {
    console.warn('[MANUAL-CRAWL] Auto-resume failed:', error && error.message);
    return false;
  }
}

// Recomputes scope from current settings and pushes it everywhere it is enforced.
// Extra scope hosts are stored against the target they were added for, so the next recording on a
// different target starts from that target's own host alone. Writing a flat list here was what let
// a host added during one engagement stay in scope for the next one.
async function persistExtraHostsForTarget(scopeTargetId, extraHosts) {
  if (!scopeTargetId) return;
  const stored = await chrome.storage.local.get([EXTRA_HOSTS_BY_TARGET_KEY]);
  const raw = stored[EXTRA_HOSTS_BY_TARGET_KEY];
  const byTarget = raw && typeof raw === 'object' && !Array.isArray(raw) ? raw : {};
  await chrome.storage.local.set({
    [EXTRA_HOSTS_BY_TARGET_KEY]: { ...byTarget, [scopeTargetId]: extraHosts },
  });
}

// Pulls the operator's authored scope rules for a target and parses them for local evaluation.
//
// The server stores the canonical text, which is the same text the operator typed, so the extension
// re-parses rather than trusting a pre-decomposed shape. That keeps ONE parser in JS: if the
// canonical form and this parser ever disagree, every test in scoperules.test.mjs fails.
//
// A target with no rules returns an empty list, which is what keeps the pre-rules behaviour intact.
async function fetchScopeRules(apiBase, scopeTargetId) {
  if (!scopeTargetId) return { rules: [], error: null };
  try {
    const res = await getJSON(`${apiBase}/scope-rules/${scopeTargetId}`, 8000);
    if (!res.ok) return { rules: [], error: null };
    const body = res.body;
    // The rules of the targets above this one hold here too.
    const rows = [...(body.rules || []), ...(body.inherited_rules || [])].filter((row) => row.enabled !== false);
    const serverCount = rows.length;
    const rules = [];
    for (const row of rows) {
      const parsed = parseScopeRule(row.canonical);
      // A rule the server accepted but this parser rejects is a REAL divergence between the two
      // evaluators, which is the failure the shared vectors exist to prevent. Keeping the rest
      // would silently widen the local boundary if the unparsed one were a deny, so the whole set
      // is abandoned and the host list stays in charge as the narrower of the two.
      //
      // This is reported rather than merely logged: silently recording by a different boundary
      // than the scanners enforce is exactly the condition an operator must not have to discover
      // from a console they never open.
      if (parsed.error) {
        return {
          rules: [],
          error: `Scope rule "${row.canonical}" was accepted by the framework but could not be `
               + `parsed by the extension (${parsed.error}). All ${serverCount} rules have been `
               + `ignored and the host list is being used instead. Recording may be narrower than `
               + `the framework's own boundary until this is fixed.`,
        };
      }
      parsed.id = row.id;
      parsed.level = row.level || 0;
      rules.push(parsed);
    }
    return { rules, error: null };
  } catch (error) {
    // A network failure is not a divergence: the framework may simply be down, and the host list
    // is the correct fallback. Reported at a lower key than a parse divergence.
    console.warn('[MANUAL-CRAWL] could not load scope rules:', error.message);
    return { rules: [], error: null };
  }
}

// Loads the hosts classified as AUTH HOSTS for a target: reachable to refresh a session but never
// scanned. Read from the server, which is authoritative (the operator's classification is persisted
// as an auth_host row). A failure returns an empty list rather than throwing: an auth host that did
// not load is simply not rescued by shouldCapture, which fails to the safe side (the host stays
// refused) rather than widening anything.
async function fetchAuthHosts(apiBase, scopeTargetId) {
  if (!scopeTargetId) return [];
  try {
    const res = await getJSON(`${apiBase}/manual-crawl/hosts/${scopeTargetId}`, 8000);
    if (!res.ok || !res.body || !Array.isArray(res.body.hosts)) return [];
    return res.body.hosts
      .filter((h) => h && h.auth_host && h.host)
      .map((h) => normalizeHostEntry(h.host))
      .filter(Boolean);
  } catch (error) {
    console.warn('[MANUAL-CRAWL] could not load auth hosts:', error.message);
    return [];
  }
}

async function applyScopeChange(settingsPatch) {
  const state = await getState();
  const settings = { ...(state.settings || {}), ...settingsPatch };
  const targetUrlObj = normalizeTargetUrl(state.targetUrl);
  const scopeHosts = buildScopeHosts(targetUrlObj, settings);
  const ruleLoad = await fetchScopeRules(state.apiBase, settings.scopeTargetId);
  const scopeRules = ruleLoad.rules;

  // A host that just came into scope is no longer "observed out of scope". Which boundary decides
  // that has to match the one shouldCapture uses, or a host disappears from the list the operator
  // clicks to add it while still being dropped.
  const observed = { ...state.observedOutOfScope };
  Object.keys(observed).forEach((host) => {
    if (hostStaysInScope({ scopeRules, scopeHosts }, host)) delete observed[host];
  });

  await updateState({
    settings, scopeHosts, scopeRules, observedOutOfScope: observed,
    scopeRulesError: ruleLoad.error,
  });
  await pushConfigToPages();
  if (state.deepCapture && state.deepCapture.enabled) await refreshDeepCapture();
  void broadcastState();
  return scopeHosts;
}

/* ------------------------------------------------------------------ deep capture wiring */

configureDeepCapture({
  onCapture: (record) => void submitCapture(record, 'debugger'),
  getConfig: async () => {
    const state = await getState();
    const limit = maxBodyBytes(state);
    return {
      active: state.active,
      captureResponseBodies: captureResponseBodies(state),
      captureMediaBodies: captureMediaBodies(state),
      maxMediaBytes: maxMediaBytes(state),
      inScope: (url) => shouldCapture(url, state).capture,
      isTextualMime,
      base64ToBytes,
      buildMediaBlob,
      truncate: (body) => truncateBody(body, limit),
    };
  },
});

// Single-flight with a trailing coalesce. chrome.tabs.onUpdated fires once per tab reaching
// 'complete', so opening a window with N tabs (or churning many at once) would otherwise launch N
// concurrent full attach sweeps, each iterating every tab: O(N*K) chrome.debugger work plus N
// state writes serialised on the write chain, right when the heartbeat needs the worker. Concurrent
// callers now share the in-flight run, and exactly one more sweep runs if a request arrived
// mid-sweep, so a tab that navigated in-scope during the sweep is still picked up.
let deepRefreshInFlight = null;
let deepRefreshPending = false;
async function refreshDeepCapture() {
  if (deepRefreshInFlight) {
    deepRefreshPending = true;
    return deepRefreshInFlight;
  }
  deepRefreshInFlight = (async () => {
    try {
      do {
        deepRefreshPending = false;
        await runDeepCaptureSync();
      } while (deepRefreshPending);
    } finally {
      deepRefreshInFlight = null;
    }
  })();
  return deepRefreshInFlight;
}

async function runDeepCaptureSync() {
  const state = await getState();
  if (!state.active || !state.deepCapture.enabled) {
    await detachAll();
    await updateState({ deepCapture: { ...state.deepCapture, attachedTabs: [], errors: [] } });
    return;
  }

  // Attach by the SAME boundary the capture path uses, or the debugger banner appears on sites the
  // operator has explicitly denied.
  const result = await syncAttachments((state.scopeRules || []).length
    ? (host) => hostStaysInScope(state, host)
    : state.scopeHosts);
  await updateState({
    deepCapture: { ...state.deepCapture, attachedTabs: result.attached, errors: result.errors },
  });
  void broadcastState();
}

/* ------------------------------------------------------------------ webRequest source */

function sweepPending() {
  const cutoff = Date.now() - PENDING_TTL_MS;
  for (const [requestId, record] of pending) {
    if (record.timestamp < cutoff) pending.delete(requestId);
  }
}

// Every stage can create the pending record. If the worker was cold-started partway through a
// request, later stages still produce a usable capture instead of dropping it entirely.
function touchPending(details) {
  let record = pending.get(details.requestId);
  if (!record) {
    record = {
      requestId: details.requestId,
      url: details.url,
      method: String(details.method || 'GET').toUpperCase(),
      tabId: typeof details.tabId === 'number' ? details.tabId : null,
      timestamp: Date.now(),
      postData: '',
      // The parsed form, kept structured until the content type is known. See extractWebRequestBody.
      formData: null,
      headers: {},
      responseHeaders: {},
      statusCode: 0,
      resourceType: details.type || '',
      redirectChain: [],
    };
    pending.set(details.requestId, record);
  }
  return record;
}

async function guardedStage(details, mutate, noteRejection) {
  const state = await getState();
  const check = shouldCapture(details.url, state);
  if (!check.capture) {
    // Counted only on the first lifecycle stage; otherwise one rejected request would be tallied
    // four or five times.
    if (noteRejection && check.outOfScopeHost) noteOutOfScope(check.outOfScopeHost);
    return null;
  }
  return mutate(touchPending(details));
}

// Capture is scoped by host, not by tab. Requests issued by a page's own service worker arrive
// with tabId -1, and OAuth popups and target="_blank" flows arrive on a different tab; filtering
// by tab id discarded all of them.
chrome.webRequest.onBeforeRequest.addListener(
  (details) => {
    void (async () => {
      sweepPending();
      await guardedStage(
        details,
        (record) => {
          applyRequestBodyStage(record, extractWebRequestBody(details.requestBody));
        },
        true
      );
    })();
  },
  { urls: ['<all_urls>'] },
  ['requestBody']
);

// 'extraHeaders' is required for Chrome to expose Cookie on requests and Set-Cookie on responses.
chrome.webRequest.onSendHeaders.addListener(
  (details) => {
    void guardedStage(details, (record) => {
      applyRequestHeadersStage(record, lowerHeaderMap(details.requestHeaders));
    });
  },
  { urls: ['<all_urls>'] },
  ['requestHeaders', 'extraHeaders']
);

chrome.webRequest.onHeadersReceived.addListener(
  (details) => {
    void guardedStage(details, (record) => {
      record.statusCode = details.statusCode;
      record.responseHeaders = lowerHeaderMap(details.responseHeaders);
    });
  },
  { urls: ['<all_urls>'] },
  ['responseHeaders', 'extraHeaders']
);

// Which method the browser uses at a redirect's destination. The page hook only learns the address.
const redirectMethods = new Map();
const REDIRECT_METHODS_MAX = 200;

function noteRedirectMethod(details) {
  if (redirectMethods.size >= REDIRECT_METHODS_MAX) redirectMethods.delete(redirectMethods.keys().next().value);
  redirectMethods.set(
    withoutFragment(details.redirectUrl),
    methodAfterRedirect(details.statusCode, String(details.method || 'GET').toUpperCase())
  );
}

// Each hop is a request of its own, stored with its own status, cookies and Location. The next hop
// uses the same requestId, so the record leaves `pending` in the same step that closes it.
chrome.webRequest.onBeforeRedirect.addListener(
  (details) => {
    noteRedirectMethod(details);
    void (async () => {
      const record = await guardedStage(details, (entry) => {
        pending.delete(details.requestId);
        return closeRedirectHop(entry, details, lowerHeaderMap(details.responseHeaders));
      });
      if (!record || isBrowserRedirect(details)) return;
      await submitCapture(toRawRecord(record), 'webrequest');
    })();
  },
  { urls: ['<all_urls>'] },
  ['responseHeaders', 'extraHeaders']
);

chrome.webRequest.onCompleted.addListener(
  (details) => {
    void (async () => {
      const record = await guardedStage(details, (entry) => {
        if (!entry.statusCode) entry.statusCode = details.statusCode;
        return entry;
      });
      if (!record) return;
      pending.delete(details.requestId);
      await submitCapture(toRawRecord(record), 'webrequest');
    })();
  },
  { urls: ['<all_urls>'] }
);

// Aborted and failed requests used to be discarded. Single-page apps cancel in-flight fetches
// constantly (route changes, React strict-mode double effects, request de-duplication), and those
// cancelled calls are still real endpoints worth testing.
chrome.webRequest.onErrorOccurred.addListener(
  (details) => {
    void (async () => {
      const record = pending.get(details.requestId);
      pending.delete(details.requestId);
      if (!record) return;

      const state = await getState();
      if (!shouldCapture(record.url, state).capture) return;

      record.error = details.error || 'request failed';
      await submitCapture(toRawRecord(record), 'webrequest');
    })();
  },
  { urls: ['<all_urls>'] }
);

function toRawRecord(record) {
  return {
    url: record.url,
    method: record.method,
    statusCode: record.statusCode,
    headers: record.headers,
    responseHeaders: record.responseHeaders,
    postData: record.postData,
    formData: record.formData || null,
    responseBody: '',
    mimeType: headerValue(record.responseHeaders, 'content-type'),
    resourceType: record.resourceType,
    redirectChain: record.redirectChain || [],
    error: record.error || '',
    durationMs: Date.now() - record.timestamp,
    tabId: record.tabId,
    timestamp: record.timestamp,
  };
}

/* ------------------------------------------------------------------ page hook source */

// The one place the page hook's configuration is decided, because two independent sessions can
// want it on. The manual crawl owns it whenever it is running, exactly as before. When only an auth
// recording is running the hook is switched on for the hosts that recording has already seen:
// webRequest cannot read a response body, and the login response carrying the session token is the
// entire point of recording an auth flow. Hook records that arrive with no crawl running are
// dropped by submitCapture and used only as a body source by the recorder.
// The page hook (injected.js) matches hosts with a simple suffix test against scopeHosts; it cannot
// run the rule evaluator. So when scope RULES are active, feeding it only the host list makes it
// BLIND to every host a rule allows but the host list omits — e.g. a target on console.tailspin.example
// with a rule allowing api.tailspin-cloud.example gets webRequest metadata for the API but NONE of its request
// or response bodies, which is the whole point of the hook. This unions the host list with the
// literal hosts named by allow-rules (host / subtree / subdomains kinds) so the hook is never
// narrower than shouldCapture. It can be broader (an exact = rule becomes suffix-matched, a deny is
// not subtracted), but that is safe: submitCapture re-checks shouldCapture (which honours exact
// hosts and denies) before anything is queued, so the worker drops any over-capture. contains/regex
// rules cannot be reduced to a host and fall back to the host list only.
function hookScopeHosts(state) {
  const base = state.scopeHosts || [];
  const rules = state.scopeRules || [];
  // Auth hosts are unioned in regardless of rules: the page hook must read the OAuth/token request
  // and response bodies on an auth host (that is where the refreshable credential is), even though
  // that host is out of the scan boundary. shouldCapture rescues the same host on the webRequest
  // path; this keeps the hook path in step so a body-bearing token exchange is not half-captured.
  const authHosts = state.authHosts || [];
  if (!rules.length) {
    return authHosts.length ? Array.from(new Set([...base, ...authHosts])) : base;
  }
  // Allow AND auth rules both need the page hook reading bodies on their hosts: allow so the in-scope
  // app is captured in full, auth so the token exchange body on an IdP host is captured for refresh.
  const ruleHosts = rules
    .filter((r) => r && r.enabled !== false && (r.effect === 'allow' || r.effect === 'auth') && r.value
      && (r.kind === 'host' || r.kind === 'subtree' || r.kind === 'subdomains'))
    .map((r) => r.value);
  return Array.from(new Set([...base, ...ruleHosts, ...authHosts]));
}

async function buildHookConfig() {
  const state = await getState();
  if (state.active) {
    return {
      active: true,
      scopeHosts: hookScopeHosts(state),
      maxBodyBytes: maxBodyBytes(state),
      captureResponseBodies: captureResponseBodies(state),
      captureMediaBodies: captureMediaBodies(state),
      maxMediaBytes: maxMediaBytes(state),
    };
  }

  const auth = await getAuthState();
  if (auth.active) {
    return {
      active: true,
      scopeHosts: auth.observedHosts || [],
      maxBodyBytes: AUTH_MAX_BODY_BYTES,
      captureResponseBodies: true,
      // An auth recording has no blob store of its own, so the page hook is told not to take the
      // media path while only a recording is running: a blob nothing can store is a body lost.
      captureMediaBodies: false,
    };
  }

  return {
    active: false,
    scopeHosts: [],
    maxBodyBytes: maxBodyBytes(state),
    captureResponseBodies: captureResponseBodies(state),
    captureMediaBodies: captureMediaBodies(state),
    maxMediaBytes: maxMediaBytes(state),
  };
}

// Pushes the current scope to every page hook. The hook does no work while inactive, so this is
// also how capture is switched off inside pages.
async function pushConfigToPages() {
  const config = await buildHookConfig();

  try {
    const tabs = await chrome.tabs.query({ url: ['http://*/*', 'https://*/*'] });
    tabs.forEach((tab) => {
      chrome.tabs.sendMessage(tab.id, { action: 'hookConfig', config }).catch(() => {});
    });
  } catch (error) {
    /* tabs unavailable */
  }
  return config;
}

/* ------------------------------------------------------------------ auth flow recording */

// Recording an authentication flow is a second, completely independent session. It shares the
// service worker and the webRequest event stream with the manual crawl and nothing else: its own
// storage keys, its own queue, its own alarm, its own write chain, its own endpoints. Either can be
// started and stopped while the other runs, and neither needs the other to be active.
//
// The capture rule is the inverse of the crawl's: while recording, every request the browser makes
// is recorded, in order, with no scope filter at all. That is deliberate. A real login leaves the
// target's domain almost immediately (an identity provider, an MFA vendor, a magic-link
// redirector), and the hop that hands the session back is exactly the one worth replaying, so a
// host filter would record half a flow and the half it dropped would be the interesting half.

const AUTH_KEEPALIVE_ALARM = 'ars0n-auth-recording-keepalive';
const AUTH_STATE_KEY = 'authRecordingState';
const AUTH_QUEUE_KEY = 'authRecordingQueue';

const AUTH_CATEGORIES = ['register', 'login', 'mfa_otp', 'magic_link', 'reset'];

const AUTH_FLUSH_BATCH_SIZE = 25;
const AUTH_FLUSH_BATCH_BYTES = 3 * 1024 * 1024;
const AUTH_FLUSH_DEBOUNCE_MS = 1500;
const AUTH_HEARTBEAT_INTERVAL_MS = 20000;
// A finished record waits this long before it is uploaded, so a response body arriving late from
// the page hook still lands on the row it belongs to instead of being dropped.
const AUTH_SETTLE_MS = 1500;
// Matches the crawl's per-body cap. A login response carrying a full user object plus an embedded
// token exceeded the old 128 KB on real targets, and that response is the entire point of a
// recording.
const AUTH_MAX_BODY_BYTES = 2 * 1024 * 1024;
// Smaller than the crawl's budget because both queues share the same ~10 MB of session storage and
// the crawl is the one that runs for hours; a recording is a couple of minutes long.
const AUTH_QUEUE_BYTE_LIMIT = 2 * 1024 * 1024;
const AUTH_MAX_QUEUE_LENGTH = 3000;
const AUTH_PENDING_TTL_MS = 120000;
const AUTH_BODY_STASH_TTL_MS = 30000;
const AUTH_BODY_STASH_LIMIT = 80;
const AUTH_HOST_LIMIT = 40;
const AUTH_SEQ_BLOCK = 100;
const AUTH_SEQ_REFILL_AT = 32;

const EMPTY_AUTH_STATE = {
  // Set when this recording was started in the framework UI rather than in the popup. Adopted
  // recordings watch for the UI stopping them; ones started here are stopped from here.
  adopted: false,
  active: false,
  recordingId: null,
  scopeTargetId: null,
  name: '',
  category: 'login',
  baseUrl: '',
  apiBase: 'http://localhost/api',
  // High-water mark for sequence numbers, reserved in blocks. See allocateAuthSeq.
  nextSeq: 1,
  // Hosts this recording has already touched. Only used to switch the page hook on for them when
  // no manual crawl is running; see buildHookConfig.
  observedHosts: [],
  startedAt: null,
  lastHeartbeatAt: null,
  lastError: null,
  // As in the crawl state. unsentWarned: Stop was pressed once while steps could not be sent.
  pairAgain: false,
  unsentWarned: false,
  stats: { requestCount: 0, queuedCount: 0, failedCount: 0, bodiesShed: 0 },
};

// In-flight webRequest records, keyed by requestId. Separate from the crawl's `pending` map on
// purpose: the crawl only creates a pending record for requests that pass its scope filter, and the
// recorder has to see the ones it rejects.
const authPending = new Map();

// Response bodies from the page hook, keyed by method+url, waiting for the webRequest record that
// they belong to. webRequest never sees a body and the hook never sees the real request headers, so
// neither source is complete on its own.
const authBodyStash = new Map();

let authFlushTimer = null;
let authFlushInFlight = null;
let authFlushScheduledAt = 0;
let authSeqCursor = 0;
let authSeqCeiling = 0;
let authSeqReserving = null;

/* --------------------------------------------------------------- auth state storage */

let authStateCache = null;
let authStateLoad = null;
let authWriteChain = Promise.resolve();

// A write chain of its own, not the crawl's. Sharing one would let a slow auth upload hold up a
// crawl capture, and the whole point of this section is that the two cannot interfere.
function authExclusive(fn) {
  const next = authWriteChain.then(fn);
  authWriteChain = next.then(
    () => {},
    () => {}
  );
  return next;
}

function mergeAuthDefaults(stored) {
  const base = { ...EMPTY_AUTH_STATE, ...(stored || {}) };
  base.stats = { ...EMPTY_AUTH_STATE.stats, ...(base.stats || {}) };
  base.observedHosts = Array.isArray(base.observedHosts) ? base.observedHosts : [];
  return base;
}

async function getAuthState() {
  if (authStateCache) return authStateCache;
  if (!authStateLoad) {
    authStateLoad = chrome.storage.session
      .get([AUTH_STATE_KEY])
      .then((stored) => {
        authStateCache = mergeAuthDefaults(stored[AUTH_STATE_KEY]);
        return authStateCache;
      })
      .catch(() => {
        authStateCache = { ...EMPTY_AUTH_STATE };
        return authStateCache;
      })
      .finally(() => {
        authStateLoad = null;
      });
  }
  return authStateLoad;
}

// Writes without taking the chain, so it is safe to call from inside authExclusive. Calling
// updateAuthState there instead would deadlock: the inner write would wait on the outer one.
async function writeAuthState(next) {
  authStateCache = mergeAuthDefaults(next);
  await chrome.storage.session.set({ [AUTH_STATE_KEY]: authStateCache }).catch(() => {});
  return authStateCache;
}

function setAuthState(next) {
  return authExclusive(() => writeAuthState(next));
}

function updateAuthState(patch) {
  return authExclusive(async () => {
    const current = await getAuthState();
    return writeAuthState({ ...current, ...patch });
  });
}

// For patches that have to be computed from the current value, so a capture landing mid-upload
// cannot have its count overwritten by a stale read.
function mutateAuthState(fn) {
  return authExclusive(async () => {
    const current = await getAuthState();
    return writeAuthState(fn(current));
  });
}

function clearAuthState() {
  return authExclusive(async () => {
    authSeqCursor = 0;
    authSeqCeiling = 0;
    await chrome.storage.session.set({ [AUTH_QUEUE_KEY]: [] }).catch(() => {});
    return writeAuthState({ ...EMPTY_AUTH_STATE });
  });
}

async function loadAuthQueue() {
  const stored = await chrome.storage.session.get([AUTH_QUEUE_KEY]);
  return stored[AUTH_QUEUE_KEY] || [];
}

async function persistAuthQueue(queue) {
  try {
    await chrome.storage.session.set({ [AUTH_QUEUE_KEY]: queue });
  } catch (error) {
    // Almost certainly the session storage quota, shared with the crawl queue. Say so rather than
    // swallowing it: the symptom is otherwise a recording that quietly stops growing.
    console.warn('[AUTH-RECORDING] Queue write rejected:', error && error.message);
  }
}

/* --------------------------------------------------------------- sequence numbers */

// The worker owns the sequence number so that ordering survives batching: uploads can be retried,
// split, or arrive out of order, and the framework still knows what happened in what order.
//
// The number is allocated when a request *starts*, not when it finishes, because completion order
// is not request order and an auth flow read back in completion order can be nonsense. Allocation
// is synchronous by design: two webRequest stages for the same request can be in flight at once,
// and an await between "do we have a record" and "store the record" would let both create one.
//
// Blocks are reserved in session storage up front so a service worker restart mid-recording can
// never hand the same number out twice, which would collide with UNIQUE(recording_id, seq). The
// cost is a gap in the numbering after a restart, and nothing reads the numbers as a dense range.
function reserveAuthSeqBlock() {
  if (authSeqReserving) return authSeqReserving;
  authSeqReserving = authExclusive(async () => {
    const current = await getAuthState();
    const from = Math.max(current.nextSeq || 1, authSeqCursor);
    await writeAuthState({ ...current, nextSeq: from + AUTH_SEQ_BLOCK });
    // The new range begins where the last one ended, so a refill that arrives while the current
    // block still has room just extends the run. Moving the cursor unconditionally would punch a
    // hole in the numbering on every refill instead of only after a restart.
    if (authSeqCursor >= authSeqCeiling) authSeqCursor = Math.max(authSeqCursor, from);
    authSeqCeiling = from + AUTH_SEQ_BLOCK;
  }).finally(() => {
    authSeqReserving = null;
  });
  return authSeqReserving;
}

function ensureAuthSeqBlock() {
  if (authSeqCeiling > authSeqCursor) return Promise.resolve();
  return reserveAuthSeqBlock();
}

function allocateAuthSeq() {
  const seq = authSeqCursor++;
  // Refill well before the block runs out, so allocation never has to wait on storage.
  if (authSeqCursor + AUTH_SEQ_REFILL_AT >= authSeqCeiling) void reserveAuthSeqBlock();
  return seq;
}

/* --------------------------------------------------------------- capture predicate */

function authShouldRecord(url, state) {
  if (!state.active || !state.recordingId) return false;

  let parsed;
  try {
    parsed = new URL(url);
  } catch (error) {
    return false;
  }

  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return false;

  // There is no host filter here on purpose; see the note at the top of this section. The single
  // exclusion is our own traffic to the framework, which would otherwise record the upload that is
  // recording it and never stop growing.
  try {
    if (parsed.origin === new URL(state.apiBase).origin) return false;
  } catch (error) {
    /* apiBase malformed; fall through and record it */
  }

  return true;
}

// Sub-resources are still recorded, because "every request in order" is what makes the flow
// reconstructable, but they are marked so the framework's UI can hide them and the import does not
// turn a page's worth of images into auth flow steps. The user can flip this per request.
function isAuthRelevantResource(resourceType) {
  return !['image', 'font', 'media', 'stylesheet', 'csp_report', 'ping'].includes(
    String(resourceType || '')
  );
}

/* --------------------------------------------------------------- record assembly */

function sweepAuthPending() {
  const cutoff = Date.now() - AUTH_PENDING_TTL_MS;
  for (const [requestId, record] of authPending) {
    if (record.startedAt < cutoff) authPending.delete(requestId);
  }
}

// Every stage can create the record, so a worker cold start partway through a request still yields
// a usable row instead of a hole in the sequence.
function authTouch(details) {
  let record = authPending.get(details.requestId);
  if (!record) {
    record = {
      seq: allocateAuthSeq(),
      url: details.url,
      method: String(details.method || 'GET').toUpperCase(),
      startedAt: Date.now(),
      headers: {},
      postData: '',
      responseHeaders: {},
      setCookies: [],
      statusCode: 0,
      responseBody: '',
      resourceType: details.type || '',
    };
    authPending.set(details.requestId, record);
    return record;
  }

  // A redirect reuses the requestId, and the follow-up stages report the new URL and the method the
  // browser actually used for it.
  if (details.url) record.url = details.url;
  if (details.method) record.method = String(details.method).toUpperCase();
  if (details.type) record.resourceType = details.type;
  return record;
}

function applyAuthResponseHeaders(record, headerArray) {
  record.responseHeaders = lowerHeaderMap(headerArray);
  // Set-Cookie is ALSO collected as its own list, because auth_flow_steps.set_cookies is the column
  // session-token extraction and the replay cookie jar read. lowerHeaderMap keeps every value now,
  // so this is no longer a workaround for a lossy header map; it is the shape those two readers
  // want, and the two are kept in step deliberately.
  record.setCookies = (headerArray || [])
    .filter((header) => header && header.name && header.name.toLowerCase() === 'set-cookie')
    .map((header) => header.value || '');
}

function byteLength(text) {
  try {
    return new TextEncoder().encode(text).length;
  } catch (error) {
    return String(text).length;
  }
}

// Builds the wire-format request the replay engine parses back with http.ReadRequest. Getting this
// right here is what makes a recorded step replayable without a round of guessing on the server.
function buildRawRequest(method, url, headers, body) {
  let target = '/';
  let host = '';
  try {
    const parsed = new URL(url);
    target = (parsed.pathname || '/') + (parsed.search || '');
    host = parsed.host;
  } catch (error) {
    target = url;
  }

  const lines = [`${method} ${target} HTTP/1.1`];
  if (host) lines.push(`Host: ${host}`);

  Object.keys(headers || {}).forEach((name) => {
    const lower = name.toLowerCase();
    if (lower === 'host') return;
    // Content-Length is recomputed below: the stored body may have been truncated, and a length
    // that disagrees with the body makes the parse hang or fail.
    if (lower === 'content-length') return;
    // Chrome reports HTTP/2 pseudo-headers on some paths. They are not legal in an HTTP/1.1
    // request line block and http.ReadRequest rejects the whole request over one of them.
    if (lower.startsWith(':')) return;
    // The replay engine sends this request itself, so an encoding the browser negotiated would
    // describe a body we are storing decoded.
    if (lower === 'transfer-encoding' || lower === 'content-encoding' || lower === 'accept-encoding') return;
    // A repeated header name is stored as an array and has to be written back out as one line per
    // value; joining them would change what the request says.
    const value = headers[name];
    if (Array.isArray(value)) value.forEach((item) => lines.push(`${name}: ${item}`));
    else lines.push(`${name}: ${value}`);
  });

  if (body) lines.push(`Content-Length: ${byteLength(body)}`);

  return lines.join('\r\n') + '\r\n\r\n' + (body || '');
}

function authStashKey(method, url) {
  return mergeKey(method, url);
}

function takeAuthStash(key) {
  const entry = authBodyStash.get(key);
  if (!entry) return null;
  authBodyStash.delete(key);
  if (Date.now() - entry.at > AUTH_BODY_STASH_TTL_MS) return null;
  return entry;
}

function buildAuthRow(record) {
  // A body the page hook already reported for this request, if it beat the webRequest completion.
  const stashed = takeAuthStash(authStashKey(record.method, record.url));
  if (stashed) {
    if (!record.responseBody) record.responseBody = stashed.responseBody || '';
    if (!record.postData) record.postData = stashed.postData || '';
  }

  // Encoded HERE rather than at onBeforeRequest, because this is the first point the content type
  // is known: onSendHeaders is registered with 'extraHeaders' and has already written record.headers
  // by now. A login form is the request this matters most for, and serializing it as JSON produced
  // a raw_request the application answers with 400.
  const authContentType = headerValue(record.headers, 'content-type') || '';
  const rawRequestBody = record.formData
    ? encodeFormBody(record.formData, authContentType)
    : record.postData || '';
  const requestBody = truncateBody(rawRequestBody, AUTH_MAX_BODY_BYTES);
  const responseBody = truncateBody(record.responseBody || '', AUTH_MAX_BODY_BYTES);

  let host = '';
  try {
    host = new URL(record.url).host;
  } catch (error) {
    /* unparseable url; the row still carries it verbatim */
  }

  return {
    seq: record.seq,
    method: record.method,
    url: record.url,
    host,
    raw_request: buildRawRequest(record.method, record.url, record.headers, requestBody.body),
    request_headers: record.headers || {},
    request_body: requestBody.body,
    response_status: record.statusCode || 0,
    response_headers: record.responseHeaders || {},
    response_body: responseBody.body,
    set_cookies: record.setCookies || [],
    resource_type: record.resourceType || '',
    duration_ms: Math.max(0, Date.now() - record.startedAt),
    included: isAuthRelevantResource(record.resourceType),
    occurred_at: new Date(record.startedAt).toISOString(),
    _settleUntil: Date.now() + AUTH_SETTLE_MS,
    _matchKey: authStashKey(record.method, record.url),
  };
}

function stripAuthInternal(row) {
  const clean = { ...row };
  delete clean._settleUntil;
  delete clean._matchKey;
  return clean;
}

// Shedding a body is data loss, so it is never silent: the count is carried in the recording's
// stats where the popup and the framework's recording view both read it, and a shed row keeps a
// note in place of the body rather than an empty string that reads like "the server sent nothing".
function shedAuthBodies(row) {
  if (!row.request_body && !row.response_body) return row;
  return {
    ...row,
    request_body: row.request_body ? SHED_BODY_NOTE : '',
    response_body: row.response_body ? SHED_BODY_NOTE : '',
  };
}

const SHED_BODY_NOTE =
  '[body dropped by the extension: the recording queue was over its storage budget before this ' +
  'row could be uploaded. Re-record this step to capture it.]';

async function enqueueAuthRequest(record) {
  const state = await getAuthState();
  if (!state.active || !state.recordingId) return;

  const row = buildAuthRow(record);
  let newHost = '';

  await authExclusive(async () => {
    const current = await getAuthState();
    if (!current.active) return;

    const queue = await loadAuthQueue();
    queue.push(row);

    let dropped = 0;
    let shed = 0;
    if (queue.length > AUTH_MAX_QUEUE_LENGTH) {
      dropped = queue.length - AUTH_MAX_QUEUE_LENGTH;
      queue.splice(0, dropped);
    }

    // Same bargain the crawl queue makes: shed bodies from the oldest rows before dropping a row
    // outright, because a step recorded without its body can still be replayed and a missing step
    // breaks the sequence.
    // Running total adjusted by each row's own delta, not a full JSON.stringify of the whole queue
    // per iteration (the crawl queue was fixed the same way): replacing a row changes the whole-queue
    // size by exactly (new - old), and a shift also removes one separator comma.
    let bytes = approximateSize(queue);
    for (let i = 0; i < queue.length && bytes > AUTH_QUEUE_BYTE_LIMIT; i++) {
      if (!queue[i].request_body && !queue[i].response_body) continue;
      const before = approximateSize(queue[i]);
      queue[i] = shedAuthBodies(queue[i]);
      bytes -= before - approximateSize(queue[i]);
      shed++;
    }
    while (queue.length > 1 && bytes > AUTH_QUEUE_BYTE_LIMIT) {
      bytes -= approximateSize(queue[0]) + 1;
      queue.shift();
      dropped++;
    }

    await persistAuthQueue(queue);

    const observedHosts = current.observedHosts || [];
    if (row.host && !observedHosts.includes(row.host)) newHost = row.host;

    await writeAuthState({
      ...current,
      observedHosts: newHost ? [...observedHosts, newHost].slice(-AUTH_HOST_LIMIT) : observedHosts,
      stats: {
        ...current.stats,
        requestCount: current.stats.requestCount + 1,
        queuedCount: queue.length,
        failedCount: current.stats.failedCount + dropped,
        bodiesShed: (current.stats.bodiesShed || 0) + shed,
      },
    });
  });

  // A host this recording had not seen before means the page hook is not yet reading bodies there.
  // Pushing the configuration again costs one message per tab and buys the response body of every
  // request after this one, which on an identity provider is the request that matters.
  if (newHost) await pushConfigToPages();

  scheduleAuthFlush();
  void broadcastAuthState();
}

async function takeHookRecord(record, tabId) {
  for (const part of splitRedirectedHook(record, redirectMethods)) {
    await submitCapture({ ...part, tabId }, 'hook');
    await noteAuthHookRecord(part);
  }
}

// The page hook is the only source that can see a response body. Its records are never rows of
// their own: webRequest sees every request the browser makes, so a hook record always describes a
// request the recorder already has or is about to have, and enqueuing it separately would duplicate
// the step. It is matched onto a row still inside its settle window, or stashed for the row that is
// about to be built.
async function noteAuthHookRecord(record) {
  if (!record || !record.url) return;
  const state = await getAuthState();
  if (!state.active) return;
  if (!record.responseBody && !record.postData) return;

  const key = authStashKey(record.method, record.url);

  const patched = await authExclusive(async () => {
    const queue = await loadAuthQueue();
    const now = Date.now();
    for (let i = queue.length - 1; i >= 0; i--) {
      const row = queue[i];
      if (row._matchKey !== key) continue;
      if (row._settleUntil <= now) break; // already sealed, and older rows are older still
      if (row.response_body && row.request_body) return true;

      queue[i] = {
        ...row,
        response_body: row.response_body || truncateBody(record.responseBody || '', AUTH_MAX_BODY_BYTES).body,
        request_body: row.request_body || truncateBody(record.postData || '', AUTH_MAX_BODY_BYTES).body,
      };
      await persistAuthQueue(queue);
      return true;
    }
    return false;
  });

  if (patched) return;

  if (authBodyStash.size >= AUTH_BODY_STASH_LIMIT) {
    const oldest = authBodyStash.keys().next();
    if (!oldest.done) authBodyStash.delete(oldest.value);
  }
  authBodyStash.set(key, {
    responseBody: record.responseBody || '',
    postData: record.postData || '',
    at: Date.now(),
  });
}

/* --------------------------------------------------------------- auth webRequest source */

// These listeners are registered separately from the crawl's rather than sharing them. The two
// sessions have opposite filtering rules and independent lifecycles, and keeping the registrations
// apart is what guarantees that starting or stopping one cannot change what the other records.

async function authStage(details, mutate) {
  const state = await getAuthState();
  if (!authShouldRecord(details.url, state)) return null;
  await ensureAuthSeqBlock();
  // No await between here and storing the record: authTouch has to be atomic against the other
  // stages of the same request, which are running in their own callbacks.
  const record = authTouch(details);
  if (mutate) mutate(record);
  return record;
}

chrome.webRequest.onBeforeRequest.addListener(
  (details) => {
    void (async () => {
      sweepAuthPending();
      await authStage(details, (record) => {
        const parsed = extractWebRequestBody(details.requestBody);
        if (parsed.text) record.postData = parsed.text;
        if (parsed.formData) record.formData = parsed.formData;
      });
    })();
  },
  { urls: ['<all_urls>'] },
  ['requestBody']
);

// 'extraHeaders' is what makes Chrome expose Cookie here and Set-Cookie below, and a login flow is
// mostly cookies.
chrome.webRequest.onSendHeaders.addListener(
  (details) => {
    void authStage(details, (record) => {
      record.headers = lowerHeaderMap(details.requestHeaders);
    });
  },
  { urls: ['<all_urls>'] },
  ['requestHeaders', 'extraHeaders']
);

chrome.webRequest.onHeadersReceived.addListener(
  (details) => {
    void authStage(details, (record) => {
      record.statusCode = details.statusCode;
      applyAuthResponseHeaders(record, details.responseHeaders);
    });
  },
  { urls: ['<all_urls>'] },
  ['responseHeaders', 'extraHeaders']
);

// Each redirect hop becomes its own recorded request. The crawl folds hops into a redirect chain,
// but an OAuth handshake *is* its redirects: the Location carrying the code and the Set-Cookie
// riding along with it are the substance of the flow, and a recording that stored only the final
// destination could not be replayed step by step.
chrome.webRequest.onBeforeRedirect.addListener(
  (details) => {
    void (async () => {
      const record = await authStage(details, (entry) => {
        entry.statusCode = details.statusCode;
        applyAuthResponseHeaders(entry, details.responseHeaders);
      });
      if (!record) return;
      if (isBrowserRedirect(details)) {
        authPending.delete(details.requestId);
        return;
      }
      // The redirected request reuses this requestId, so the hop has to be closed out here. The
      // stages that follow will create a fresh record, with a fresh sequence number, for the
      // destination.
      authPending.delete(details.requestId);
      await enqueueAuthRequest(record);
    })();
  },
  { urls: ['<all_urls>'] },
  ['responseHeaders', 'extraHeaders']
);

chrome.webRequest.onCompleted.addListener(
  (details) => {
    void (async () => {
      const record = await authStage(details, (entry) => {
        if (!entry.statusCode) entry.statusCode = details.statusCode;
      });
      if (!record) return;
      authPending.delete(details.requestId);
      await enqueueAuthRequest(record);
    })();
  },
  { urls: ['<all_urls>'] }
);

// A cancelled or failed request is still part of the story of a login attempt, so it is recorded
// with whatever was observed rather than discarded.
chrome.webRequest.onErrorOccurred.addListener(
  (details) => {
    void (async () => {
      const record = authPending.get(details.requestId);
      authPending.delete(details.requestId);
      if (!record) return;

      const state = await getAuthState();
      if (!authShouldRecord(details.url, state)) return;
      await enqueueAuthRequest(record);
    })();
  },
  { urls: ['<all_urls>'] }
);

/* --------------------------------------------------------------- auth upload */

function scheduleAuthFlush(delayMs) {
  // Same semantics as the crawl scheduleFlush: an explicit 0 is honoured (not coerced to the
  // debounce), and a sooner request re-arms an already-pending timer so a 1.5s debounce is not stuck
  // behind a 10s retry timer.
  const delay = delayMs === undefined ? AUTH_FLUSH_DEBOUNCE_MS : delayMs;
  const targetAt = Date.now() + delay;
  if (authFlushTimer) {
    if (targetAt >= authFlushScheduledAt) return;
    clearTimeout(authFlushTimer);
  }
  authFlushScheduledAt = targetAt;
  authFlushTimer = setTimeout(() => {
    authFlushTimer = null;
    void flushAuthQueue();
  }, delay);
}

// Returns the in-flight flush when one is already running, so Stop actually waits for the queue to
// drain instead of returning early and stranding the tail of the flow.
function flushAuthQueue(options) {
  if (authFlushInFlight) return authFlushInFlight;
  authFlushInFlight = runAuthFlush(options || {}).finally(() => {
    authFlushInFlight = null;
  });
  return authFlushInFlight;
}

// The queue is appended to with a constant settle window, so it is already ordered by deadline and
// taking a prefix is always correct.
function takeSettledAuth(queue, now, limit, byteLimit) {
  const ready = [];
  let bytes = 0;
  for (const row of queue) {
    if (row._settleUntil > now) break;
    const size = approximateSize(row);
    // Always take at least one, so a single oversized row cannot wedge the queue forever.
    if (ready.length > 0 && byteLimit && bytes + size > byteLimit) break;
    ready.push(row);
    bytes += size;
    if (ready.length >= limit) break;
  }
  return ready;
}

// Removes exactly the uploaded rows by their unique seq, not by a positional count. The old
// slice(count) could delete never-uploaded rows when enqueueAuthRequest evicted from the FRONT
// (AUTH_MAX_QUEUE_LENGTH splice / byte-budget shift) during the in-flight POST — on a login flow the
// lost row is often the token-issuing response. Matching by seq is immune to that shift and tolerates
// a row already gone.
async function dropFromAuthQueue(uploadedSeqs) {
  const drop = new Set((uploadedSeqs || []).filter((s) => s !== undefined && s !== null));
  const remaining = await authExclusive(async () => {
    const queue = await loadAuthQueue();
    const next = queue.filter((row) => !drop.has(row.seq));
    await persistAuthQueue(next);
    const current = await getAuthState();
    await writeAuthState({
      ...current,
      stats: { ...current.stats, queuedCount: next.length },
    });
    return next;
  });
  return remaining;
}

async function runAuthFlush(options) {
  try {
    const state = await getAuthState();
    if (!state.active || !state.recordingId) return;
    if (!options.force && Date.now() < authUploadHoldUntil) {
      scheduleAuthFlush(authUploadHoldUntil - Date.now());
      return;
    }

    for (;;) {
      const queue = await loadAuthQueue();
      if (queue.length === 0) break;

      // `force` ignores the settle window so Stop does not strand the last second and a half, which
      // on a login flow is usually the response that carries the session.
      const now = options.force ? Number.MAX_SAFE_INTEGER : Date.now();
      const batch = takeSettledAuth(queue, now, AUTH_FLUSH_BATCH_SIZE, AUTH_FLUSH_BATCH_BYTES);
      if (batch.length === 0) {
        const waitMs = Math.max(250, queue[0]._settleUntil - Date.now() + 50);
        scheduleAuthFlush(waitMs);
        break;
      }

      let result;
      try {
        result = await postJSON(`${state.apiBase}/auth-recording/capture`, {
          recording_id: state.recordingId,
          requests: batch.map(stripAuthInternal),
        });
      } catch (error) {
        // Keep the batch and retry on our own timer (mirrors the crawl flush); without this the
        // steps sit until the 30s keepalive tick or the next captured request.
        const aborted = error && error.name === 'AbortError';
        await updateAuthState({
          lastError: aborted
            ? 'Framework did not respond to a step upload in time; the steps are kept and will be retried.'
            : 'Framework unreachable: ' + error.message,
        });
        scheduleAuthFlush(FLUSH_RETRY_MS);
        break;
      }

      if (await stopIfRecordingEnded(result)) break;

      if (result.ok) {
        await dropFromAuthQueue(batch.map((row) => row.seq));
        // The framework's running total is authoritative: it has seen every batch, including the
        // ones uploaded before this worker was last restarted.
        await mutateAuthState((current) => ({
          ...current,
          stats: {
            ...current.stats,
            requestCount: result.body.total ?? current.stats.requestCount,
          },
          lastError: null,
          pairAgain: false,
          lastHeartbeatAt: Date.now(),
        }));
        if (state.pairAgain) await applyBadge();
        continue;
      }

      const refusal = uploadRefusal(result.status);
      if (refusal) {
        console.warn('[AUTH-RECORDING] Upload refused, keeping the batch:', result.status);
        await noteAuthRefusal(refusal);
        scheduleAuthFlush(refusal.retryMs);
        break;
      }

      // Same bargain as the crawl flush: a 413 or a 5xx is the framework saying "not right now",
      // not "these are unstorable". A recording is a couple of minutes long and every step in it
      // matters, so the batch is kept and retried rather than deleted over a transient error.
      if (result.status === 413 || result.status >= 500) {
        console.warn('[AUTH-RECORDING] Batch not accepted, keeping it for retry:', result.status, result.body);
        await mutateAuthState((current) => ({
          ...current,
          lastError: result.status === 413
            ? `Framework refused a ${Math.round(approximateSize(batch) / 1024)} KB batch as too large. ` +
              'The steps are kept and will be retried.'
            : `Framework error ${result.status} while storing ${batch.length} steps. ` +
              'They are kept and will be retried.',
        }));
        scheduleAuthFlush(FLUSH_RETRY_MS);
        break;
      }

      console.error('[AUTH-RECORDING] Batch rejected:', result.status, result.body);
      await dropFromAuthQueue(batch.map((row) => row.seq));
      await mutateAuthState((current) => ({
        ...current,
        stats: { ...current.stats, failedCount: current.stats.failedCount + batch.length },
        lastError: `Framework rejected ${batch.length} recorded request(s) (${result.status})`,
      }));
    }
  } finally {
    void broadcastAuthState();
  }
}

async function noteAuthRefusal(refusal) {
  authUploadHoldUntil = Date.now() + refusal.retryMs;
  await updateAuthState({ lastError: refusal.message, pairAgain: refusal.pairAgain });
  await applyBadge();
}

// stopIfRecordingEnded stops the recorder when the framework no longer has a place for its steps. A
// recording that was replaced by a newer one answers 200, and stores nothing.
async function stopIfRecordingEnded(result) {
  const replaced = result.ok && result.body.status === 'abandoned';
  if (!replaced && result.status !== 404 && result.status !== 409) return false;
  console.warn('[AUTH-RECORDING] Recording ended by the framework:', result.body);
  await stopAuthRecordingSession({
    notifyFramework: false,
    flushFirst: false,
    reason: replaced
      ? 'This recording stopped because a newer one was started for the same target.'
      : result.body.message || 'This recording is no longer active on the framework',
  });
  return true;
}

async function sendAuthHeartbeat(force) {
  const state = await getAuthState();
  if (!state.active || !state.recordingId) return;

  const since = Date.now() - (state.lastHeartbeatAt || 0);
  if (!force && (since < AUTH_HEARTBEAT_INTERVAL_MS || Date.now() < authUploadHoldUntil)) return;

  let result;
  try {
    result = await postJSON(`${state.apiBase}/auth-recording/heartbeat`, {
      recording_id: state.recordingId,
    });
  } catch (error) {
    await updateAuthState({ lastError: 'Framework unreachable: ' + error.message });
    return;
  }

  if (await stopIfRecordingEnded(result)) return;

  if (result.ok) {
    await updateAuthState({ lastHeartbeatAt: Date.now(), lastError: null, pairAgain: false });
    if (state.pairAgain) await applyBadge();
    void broadcastAuthState();
    return;
  }

  const refusal = uploadRefusal(result.status);
  if (refusal) {
    await noteAuthRefusal(refusal);
    void broadcastAuthState();
  }
}

/* --------------------------------------------------------------- auth session control */

async function startAuthRecordingSession(recording, frameworkUrl) {
  try {
    const existing = await getAuthState();
    if (existing.active) throw new Error('A recording is already running');

    const baseUrl = (frameworkUrl || DEFAULT_FRAMEWORK_URL).replace(/\/+$/, '');
    const apiBase = baseUrl + '/api';

    const name = String((recording && recording.name) || '').trim();
    if (!recording || !recording.scopeTargetId) throw new Error('No scope target selected');
    if (!name) throw new Error('Give the flow a name');
    const category = AUTH_CATEGORIES.includes(recording.category) ? recording.category : 'login';

    const result = await postJSON(`${apiBase}/auth-recording/start`, {
      scope_target_id: recording.scopeTargetId,
      name,
      category,
      base_url: recording.baseUrl || '',
    });
    if (!result.ok) throw new Error(result.body.message || `Framework returned ${result.status}`);

    const recordingId = result.body.recording_id;
    if (!recordingId) throw new Error('Framework did not return a recording id');

    authPending.clear();
    authBodyStash.clear();
    authSeqCursor = 0;
    authSeqCeiling = 0;

    let seedHost = '';
    try {
      if (recording.baseUrl) seedHost = new URL(recording.baseUrl).host;
    } catch (error) {
      /* no usable base url; the first captured request will seed it instead */
    }

    await authExclusive(() => persistAuthQueue([]));
    await setAuthState({
      ...EMPTY_AUTH_STATE,
      active: true,
      recordingId,
      scopeTargetId: recording.scopeTargetId,
      name,
      category,
      baseUrl: recording.baseUrl || '',
      apiBase,
      nextSeq: 1,
      observedHosts: seedHost ? [seedHost] : [],
      startedAt: Date.now(),
      lastHeartbeatAt: Date.now(),
    });
    await reserveAuthSeqBlock();

    await chrome.alarms.create(AUTH_KEEPALIVE_ALARM, { periodInMinutes: 0.5 });
    await applyBadge();
    await pushConfigToPages();
    void broadcastAuthState();

    console.log('[AUTH-RECORDING] Recording started:', recordingId);
    return { success: true, recordingId };
  } catch (error) {
    console.error('[AUTH-RECORDING] Failed to start recording:', error);
    return { success: false, error: error.message };
  }
}

// unsentStepsWarning keeps a Stop from throwing steps away. Stopping empties the queue, but steps the
// framework refused because of the pairing can still be sent, so the first Stop says so and only the
// second one gives them up.
async function unsentStepsWarning() {
  const state = await getAuthState();
  if (!state.active || !state.pairAgain || state.unsentWarned) return '';
  await flushAuthQueue({ force: true });
  const unsent = (await loadAuthQueue()).length;
  if (unsent === 0) return '';
  const error = `${unsent} step(s) are not sent yet. Pair the extension again, then stop. ` +
    'Press Stop again to give them up.';
  await updateAuthState({ unsentWarned: true, lastError: error });
  void broadcastAuthState();
  return error;
}

async function stopAuthRecordingSession(options) {
  const opts = options || {};
  const state = await getAuthState();
  const stats = { ...state.stats };

  let summary = {
    recordingId: state.recordingId,
    requestCount: stats.requestCount,
    authFlowId: null,
  };

  try {
    if (state.active && state.recordingId) {
      if (opts.flushFirst !== false) {
        // Wait out any flush already running (it would otherwise swallow the force), then ship
        // everything, settle window included.
        await flushAuthQueue();
        await flushAuthQueue({ force: true });
      }
      if (opts.notifyFramework !== false) {
        try {
          const result = await postJSON(`${state.apiBase}/auth-recording/stop`, {
            recording_id: state.recordingId,
          });
          if (result.ok) {
            summary = {
              recordingId: result.body.recording_id || state.recordingId,
              requestCount: result.body.request_count ?? stats.requestCount,
              authFlowId: result.body.auth_flow_id || null,
            };
          }
        } catch (error) {
          console.warn('[AUTH-RECORDING] Could not notify framework of stop:', error.message);
        }
      }
    }
  } finally {
    await chrome.alarms.clear(AUTH_KEEPALIVE_ALARM);
    authPending.clear();
    authBodyStash.clear();
    await clearAuthState();
    if (opts.reason) await updateAuthState({ lastError: opts.reason });
    await applyBadge();
    await pushConfigToPages();
    void broadcastAuthState();
  }

  console.log('[AUTH-RECORDING] Recording stopped:', summary);
  return { success: true, ...summary, reason: opts.reason || null };
}

function publicAuthState(state) {
  return {
    active: state.active,
    recordingId: state.recordingId,
    scopeTargetId: state.scopeTargetId,
    name: state.name,
    category: state.category,
    baseUrl: state.baseUrl,
    startedAt: state.startedAt,
    stats: state.stats,
    lastError: state.lastError,
  };
}

// Only the popup listens for this. Content scripts receive messages over chrome.tabs.sendMessage,
// and none of them care about the recorder.
async function broadcastAuthState() {
  const state = await getAuthState();
  chrome.runtime
    .sendMessage({ action: 'authRecordingState', state: publicAuthState(state) })
    .catch(() => {});
}

// Restores the alarm and the sequence cursor after a worker restart, so a recording keeps running
// across the terminations MV3 does on its own schedule.
async function restoreAuthRecording() {
  const state = await getAuthState();
  if (!state.active || !state.recordingId) return;

  await reserveAuthSeqBlock();
  await chrome.alarms.create(AUTH_KEEPALIVE_ALARM, { periodInMinutes: 0.5 });
  await chrome.alarms.create(AUTH_DISCOVER_ALARM, { periodInMinutes: 0.5 });
  await flushAuthQueue();
  await sendAuthHeartbeat(true);
}

const AUTH_DISCOVER_ALARM = 'ars0n-auth-recording-discover';

/* Adopt a recording that was started from the framework UI.
 *
 * Start lives in two places: this popup, and the Record Auth Flows modal in the framework. The
 * modal's copy tells the operator "switch to the browser and sign in, the extension is capturing",
 * and without this poll that sentence was simply false. The worker only ever knew about recordings
 * it had started itself, so a recording begun in the UI collected nothing at all and the modal
 * happily displayed a request count of zero while the operator logged in.
 *
 * The modal posts a message that content.js passes on, so the worker joins at once. The poll stays for
 * a framework page the content script is not in, such as one opened before the extension was
 * installed. */
async function loadStoredSettings() {
  const stored = await chrome.storage.local.get([
    'frameworkUrl',
    'selectedScopeTargetId',
    'scopeTargetId',
  ]);
  let scopeTargetId = stored.selectedScopeTargetId || stored.scopeTargetId || null;
  if (!scopeTargetId) {
    const session = await getState();
    scopeTargetId = (session && session.scopeTargetId) || null;
  }
  return {
    frameworkUrl: stored.frameworkUrl || DEFAULT_FRAMEWORK_URL,
    scopeTargetId,
  };
}

let authDiscovery = Promise.resolve();

// One at a time: the poll and the framework page can ask in the same moment, and adopting twice would
// empty the queue the first one had started.
function discoverAuthRecording(requestedTargetId) {
  const run = authDiscovery.then(() => runAuthDiscovery(requestedTargetId));
  authDiscovery = run.catch(() => {});
  return run;
}

// runAuthDiscovery joins the open recording of one target: the one the framework page names, otherwise
// the one selected in the popup. Says whether this browser is recording it, or why not.
async function runAuthDiscovery(requestedTargetId) {
  const state = await getAuthState();
  if (state.active && !requestedTargetId) return { joined: true };

  const settings = await loadStoredSettings();
  const scopeTargetId = requestedTargetId || (settings && settings.scopeTargetId);
  if (!scopeTargetId) return { joined: false };
  if (state.active && state.scopeTargetId !== scopeTargetId) {
    return { joined: false, error: `The extension is still recording "${state.name}" for another target. Stop that one first.` };
  }

  const baseUrl = ((settings && settings.frameworkUrl) || DEFAULT_FRAMEWORK_URL).replace(/\/+$/, '');
  const apiBase = baseUrl + '/api';

  let recording = null;
  try {
    const res = await getJSON(`${apiBase}/auth-recording/active/${scopeTargetId}`, 8000);
    if (res.status === 401 || res.status === 403) {
      return { joined: false, error: 'The extension is not paired. Open it, pair it again, then start the recording.' };
    }
    if (!res.ok) return { joined: false };
    const body = res.body;
    recording = body && body.recording;
  } catch (error) {
    return { joined: false }; // The framework being unreachable is not worth logging every thirty seconds.
  }
  if (!recording || !recording.id) return { joined: false };
  if (state.active) {
    if (state.recordingId === recording.id) {
      await sendAuthHeartbeat(true); // the page is waiting to hear from the recorder
      return { joined: true };
    }
    // Opening the new recording closed the one this browser still holds.
    await stopAuthRecordingSession({ notifyFramework: false, flushFirst: false });
  }

  // Adopt it. Everything below mirrors startAuthRecordingSession except the POST, because the
  // recording already exists and starting a second one would flip this one to 'abandoned'.
  authPending.clear();
  authBodyStash.clear();
  authSeqCursor = 0;
  authSeqCeiling = 0;

  let seedHost = '';
  try {
    if (recording.base_url) seedHost = new URL(recording.base_url).host;
  } catch (error) {
    /* the first captured request will seed it instead */
  }

  await authExclusive(() => persistAuthQueue([]));
  await setAuthState({
    ...EMPTY_AUTH_STATE,
    active: true,
    adopted: true,
    recordingId: recording.id,
    scopeTargetId,
    name: recording.name || '',
    category: AUTH_CATEGORIES.includes(recording.category) ? recording.category : 'login',
    baseUrl: recording.base_url || '',
    apiBase,
    // Continue the sequence rather than restarting it. Anything already captured, by an earlier
    // worker lifetime or by the framework itself, keeps its place.
    nextSeq: Number(recording.request_count || 0) + 1,
    observedHosts: seedHost ? [seedHost] : [],
    startedAt: Date.now(),
    lastHeartbeatAt: Date.now(),
  });
  await reserveAuthSeqBlock();

  await chrome.alarms.create(AUTH_KEEPALIVE_ALARM, { periodInMinutes: 0.5 });
  await applyBadge();
  await pushConfigToPages();
  void broadcastAuthState();
  console.log('[AUTH-RECORDING] Adopted a recording started in the framework UI:', recording.id);
  // The framework page says "capturing" once it has heard from the recorder.
  await sendAuthHeartbeat(true);
  return { joined: true };
}

chrome.alarms.onAlarm.addListener((alarm) => {
  if (alarm.name !== AUTH_DISCOVER_ALARM) return;
  void discoverAuthRecording().catch(() => {});
});

chrome.alarms.onAlarm.addListener((alarm) => {
  if (alarm.name !== AUTH_KEEPALIVE_ALARM) return;
  void (async () => {
    const state = await getAuthState();
    if (!state.active) {
      await chrome.alarms.clear(AUTH_KEEPALIVE_ALARM);
      return;
    }
    sweepAuthPending();
    await flushAuthQueue();
    await sendAuthHeartbeat(false);

    // A recording stopped from the framework UI has to stop the worker too, or it keeps uploading
    // into a recording the operator considers finished.
    if (state.adopted) {
      try {
        const res = await getJSON(`${state.apiBase}/auth-recording/active/${state.scopeTargetId}`, 8000);
        if (res.ok) {
          const body = res.body;
          const live = body && body.recording;
          if (!live || live.id !== state.recordingId) {
            console.log('[AUTH-RECORDING] The adopted recording ended in the framework, stopping.');
            // Force-flush like a deliberate Stop: the recording is still live here (it only just
            // ended in the UI), so the settle-window tail — usually the token-issuing response — can
            // still be shipped. A non-force flush would skip it and setAuthState below would orphan it.
            await flushAuthQueue();
            await flushAuthQueue({ force: true });
            await setAuthState({ ...EMPTY_AUTH_STATE });
            await chrome.alarms.clear(AUTH_KEEPALIVE_ALARM);
            await applyBadge();
            await pushConfigToPages();
            void broadcastAuthState();
          }
        }
      } catch (error) {
        /* transient; the next tick tries again */
      }
    }
  })();
});

/* ------------------------------------------------------------------ keepalive */

chrome.alarms.onAlarm.addListener((alarm) => {
  if (alarm.name !== KEEPALIVE_ALARM) return;
  void (async () => {
    const state = await getState();
    if (!state.active) {
      await chrome.alarms.clear(KEEPALIVE_ALARM);
      return;
    }
    sweepPending();
    await flushOutOfScope();
    await flushQueue();
    await sendHeartbeat(false);
    if (state.deepCapture.enabled) await refreshDeepCapture();
  })();
});

chrome.runtime.onConnect.addListener((port) => {
  if (port.name !== 'ars0n-keepalive') return;

  // The port is torn down constantly during normal browsing: the content script cycles it every ~4
  // min, and every new tab/window opens one and every closed/navigated tab drops one. A
  // port.postMessage on a port that disconnected during an intervening await throws "Attempting to
  // use a disconnected port object". Left bare (as it was at the ping-reply and needConfig sites) it
  // surfaced as an Uncaught (in promise) AND aborted the rest of the handler — so the ping's reply
  // throw skipped the crawl AND auth heartbeats for that tick, feeding the heartbeat gap that the
  // abandonment latch downstream turns into a dropped session. safePost swallows the dead-port throw
  // so delivery is best-effort and the heartbeats always run.
  const safePost = (payload) => {
    try {
      port.postMessage(payload);
    } catch (error) {
      /* port already disconnected; the content script reconnects and re-pings */
    }
  };

  // A disconnect mid-handler is ordinary churn, not an error worth logging. This no-op just keeps the
  // event from being reported as unhandled; it must STAY a no-op and never touch session state or the
  // queue (tearing down here would kill the session on every ordinary tab close).
  port.onDisconnect.addListener(() => {});

  port.onMessage.addListener((message) => {
    void (async () => {
      const state = await getState();

      if (message && message.action === 'ping') {
        safePost({ action: 'state', state: publicState(state) });
        if (state.active) await sendHeartbeat(false);
        // The two sessions heartbeat independently: a recording running without a crawl still has
        // to tell the framework it is alive.
        await sendAuthHeartbeat(false);
        return;
      }

      // The page hook reports through the isolated content script, which relays over this port.
      if (message && message.action === 'hookCapture' && message.record) {
        const tabId = port.sender && port.sender.tab ? port.sender.tab.id : null;
        await takeHookRecord(message.record, tabId);
        return;
      }

      if (message && message.action === 'needConfig') {
        const config = await buildHookConfig();
        safePost({ action: 'hookConfig', config });
      }
    })();
  });
});

/* ------------------------------------------------------------------ messaging */

function publicState(state) {
  return {
    active: state.active,
    sessionId: state.sessionId,
    scopeTargetId: state.scopeTargetId,
    targetUrl: state.targetUrl,
    scopeHosts: state.scopeHosts,
    scopeRulesError: state.scopeRulesError || null,
    stats: state.stats,
    startedAt: state.startedAt,
    lastHeartbeatAt: state.lastHeartbeatAt,
    lastError: state.lastError,
    pairAgain: state.pairAgain,
    deepCapture: state.deepCapture,
    observedOutOfScope: state.observedOutOfScope,
    extraHosts: (state.settings && state.settings.extraHosts) || [],
    authHosts: state.authHosts || [],
  };
}

async function broadcastState() {
  const state = await getState();
  const payload = { action: 'sessionState', state: publicState(state) };

  chrome.runtime.sendMessage(payload).catch(() => {});

  try {
    const tabs = await chrome.tabs.query({ url: ['http://*/*', 'https://*/*'] });
    tabs.forEach((tab) => chrome.tabs.sendMessage(tab.id, payload).catch(() => {}));
  } catch (error) {
    /* tabs may be unavailable during shutdown */
  }
}

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (!message || !message.action) return false;

  // Enforce strict privilege boundary: control commands MUST originate from trusted extension
  // contexts (popup/options page with !sender.tab), never from content scripts inside web pages.
  if (requiresTrustedSender(message.action) && !isTrustedExtensionSender(sender, chrome.runtime.id)) {
    sendResponse({ success: false, error: 'Unauthorized message sender' });
    return false;
  }

  if (message.action === 'joinAuthRecording') {
    (async () => {
      const { frameworkUrl } = await loadStoredSettings();
      if (!isFrameworkPageSender(sender, chrome.runtime.id, frameworkUrl)) return { success: false };
      if (!/^[0-9a-f-]{36}$/i.test(String(message.scopeTargetId || ''))) return { success: false };
      return { success: true, ...(await discoverAuthRecording(message.scopeTargetId)) };
    })()
      .then(sendResponse)
      .catch(() => sendResponse({ success: false }));
    return true;
  }

  if (message.action === 'pairExtension') {
    (async () => {
      const check = validateFrameworkUrl(
        message.frameworkUrl || DEFAULT_FRAMEWORK_URL,
        Boolean(message.allowInsecureHttp)
      );
      if (!check.ok) {
        return { success: false, error: check.error };
      }
      const pairCode = String(message.pairCode || '').trim();
      if (!pairCode) {
        return { success: false, error: 'Pairing code is required' };
      }
      const baseUrl = check.url;
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), 10000);
      let res;
      let body = {};
      try {
        res = await fetch(`${baseUrl}/api/auth/extension/exchange`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            pair_code: pairCode,
            name: String(message.name || 'Chrome Extension').trim() || 'Chrome Extension',
          }),
          signal: controller.signal,
        });
        body = await res.json().catch(() => ({}));
      } finally {
        clearTimeout(timer);
      }
      if (!res.ok || !body.token) {
        return { success: false, error: body.message || `Pairing failed (HTTP ${res.status})` };
      }
      const userInfo = {
        email: (body.user && body.user.email) || '',
        displayName: (body.user && body.user.display_name) || '',
        role: (body.user && body.user.role) || 'member',
        tokenPrefix: body.token_prefix || '',
        scopes: body.scopes || [],
      };
      setCachedExtensionAuthToken(body.token);
      await Promise.all([
        chrome.storage.local.set({
          frameworkUrl: baseUrl,
          [ALLOW_INSECURE_HTTP_KEY]: Boolean(message.allowInsecureHttp),
          [EXTENSION_TOKEN_KEY]: body.token,
          [EXTENSION_USER_KEY]: userInfo,
        }),
        updateState({ apiBase: baseUrl + '/api' }),
        updateAuthState({ apiBase: baseUrl + '/api' }),
      ]);
      return { success: true, user: userInfo, frameworkUrl: baseUrl };
    })()
      .then(sendResponse)
      .catch((error) => sendResponse({ success: false, error: error.message }));
    return true;
  }

  if (message.action === 'unpairExtension') {
    setCachedExtensionAuthToken('');
    chrome.storage.local
      .remove([EXTENSION_TOKEN_KEY, EXTENSION_USER_KEY])
      .then(() => sendResponse({ success: true }))
      .catch((error) => sendResponse({ success: false, error: error.message }));
    return true;
  }

  if (message.action === 'getPairingStatus') {
    chrome.storage.local
      .get([EXTENSION_TOKEN_KEY, EXTENSION_USER_KEY])
      .then((stored) =>
        sendResponse({
          success: true,
          paired: Boolean(stored[EXTENSION_TOKEN_KEY]),
          user: stored[EXTENSION_USER_KEY] || null,
        })
      )
      .catch((error) => sendResponse({ success: false, error: error.message }));
    return true;
  }

  if (message.action === 'startCapture') {
    startCaptureSession(message.settings, message.frameworkUrl)
      .then(sendResponse)
      .catch((error) => sendResponse({ success: false, error: error.message }));
    return true;
  }

  if (message.action === 'stopCapture') {
    stopCaptureSession({ notifyFramework: true })
      .then(sendResponse)
      .catch((error) => sendResponse({ success: false, error: error.message }));
    return true;
  }

  if (message.action === 'getSessionState') {
    // Fold in anything observed since the last tick so the popup's out-of-scope list is current
    // the moment it is opened.
    flushOutOfScope()
      .then(getState)
      .then((state) => sendResponse({ success: true, state: publicState(state) }))
      .catch((error) => sendResponse({ success: false, error: error.message }));
    return true;
  }

  // The page hook's report path when a port is not available (for example a frame that loaded
  // before the keepalive port connected).
  if (message.action === 'hookCapture' && message.record) {
    const tabId = sender && sender.tab ? sender.tab.id : null;
    takeHookRecord(message.record, tabId)
      .then(() => sendResponse({ success: true }))
      .catch(() => sendResponse({ success: false }));
    return true;
  }

  if (message.action === 'getHookConfig') {
    buildHookConfig()
      .then((config) => sendResponse({ success: true, config }))
      .catch((error) => sendResponse({ success: false, error: error.message }));
    return true;
  }

  if (message.action === 'updateSettings') {
    getState()
      .then(async (state) => {
        if (!state.active) {
          sendResponse({ success: true });
          return;
        }
        await applyScopeChange(message.settings || {});
        sendResponse({ success: true });
      })
      .catch((error) => sendResponse({ success: false, error: error.message }));
    return true;
  }

  // Adds a host that was seen but rejected, without interrupting the recording.
  if (message.action === 'addScopeHost') {
    getState()
      .then(async (state) => {
        const host = normalizeHostEntry(message.host);
        if (!host) {
          sendResponse({ success: false, error: 'Not a usable hostname' });
          return;
        }
        const existing = (state.settings && state.settings.extraHosts) || [];
        if (existing.includes(host)) {
          sendResponse({ success: true, scopeHosts: state.scopeHosts });
          return;
        }
        const extraHosts = [...existing, host];
        await persistExtraHostsForTarget(state.scopeTargetId, extraHosts);
        const scopeHosts = await applyScopeChange({ extraHosts });
        sendResponse({ success: true, scopeHosts });
      })
      .catch((error) => sendResponse({ success: false, error: error.message }));
    return true;
  }

  // The worker holds its own parsed copy of the rules, so an edit made in the popup has to be
  // pulled through here or a recording in progress keeps enforcing the boundary it started with.
  if (message.action === 'refreshScopeRules') {
    getState()
      .then(async (state) => {
        const ruleLoad = await fetchScopeRules(
          state.apiBase, state.scopeTargetId || (state.settings && state.settings.scopeTargetId));
        const scopeRules = ruleLoad.rules;
        await updateState({ scopeRules, scopeRulesError: ruleLoad.error });
        if (state.deepCapture && state.deepCapture.enabled) await refreshDeepCapture();
        void broadcastState();
        sendResponse({ success: true, ruleCount: scopeRules.length, error: ruleLoad.error });
      })
      .catch((error) => sendResponse({ success: false, error: error.message }));
    return true;
  }

  if (message.action === 'removeScopeHost') {
    getState()
      .then(async (state) => {
        const host = normalizeHostEntry(message.host);
        const existing = (state.settings && state.settings.extraHosts) || [];
        const extraHosts = existing.filter((h) => h !== host);
        await persistExtraHostsForTarget(state.scopeTargetId, extraHosts);
        const scopeHosts = await applyScopeChange({ extraHosts });
        sendResponse({ success: true, scopeHosts });
      })
      .catch((error) => sendResponse({ success: false, error: error.message }));
    return true;
  }

  // Classifies a host as an AUTH HOST without interrupting the recording: it is recorded from now on
  // so the session it mints can be refreshed, while the server marks it in_scope=false so no scan
  // ever touches it. Both the server row and the live capture boundary are updated, and the page hook
  // is re-pushed so response bodies on the host are read from the next request onward.
  if (message.action === 'addAuthHost') {
    getState()
      .then(async (state) => {
        const host = normalizeHostEntry(message.host);
        if (!host) {
          sendResponse({ success: false, error: 'Not a usable hostname' });
          return;
        }
        const targetId = state.scopeTargetId || (state.settings && state.settings.scopeTargetId);
        if (!targetId) {
          sendResponse({ success: false, error: 'No scope target for this recording' });
          return;
        }
        // auth_host=true, in_scope=false: recorded for refresh, never scanned. The popup only offers
        // this on hosts already observed out of scope, so in_scope=false is the right classification.
        const res = await postJSON(`${state.apiBase}/manual-crawl/hosts/${targetId}`, {
          hosts: [host],
          auth_host: true,
          in_scope: false,
          auth_reason: message.reason || 'classified as an auth host from the manual-crawl popup',
        });
        if (!res.ok) {
          sendResponse({ success: false, error: (res.body && res.body.message) || `Framework returned ${res.status}` });
          return;
        }
        const existing = state.authHosts || [];
        const authHosts = existing.includes(host) ? existing : [...existing, host];
        // The host is being recorded now, so it is no longer "observed but dropped".
        const observed = { ...state.observedOutOfScope };
        delete observed[host];
        await updateState({ authHosts, observedOutOfScope: observed });
        await pushConfigToPages();
        void broadcastState();
        sendResponse({ success: true, authHosts });
      })
      .catch((error) => sendResponse({ success: false, error: error.message }));
    return true;
  }

  // Removes an auth-host classification, both server-side and in the live boundary.
  if (message.action === 'removeAuthHost') {
    getState()
      .then(async (state) => {
        const host = normalizeHostEntry(message.host) || String(message.host || '').trim().toLowerCase();
        const targetId = state.scopeTargetId || (state.settings && state.settings.scopeTargetId);
        if (targetId && host) {
          await postJSON(`${state.apiBase}/manual-crawl/hosts/${targetId}`, {
            hosts: [host],
            auth_host: false,
          }).catch(() => {});
        }
        const authHosts = (state.authHosts || []).filter((h) => h !== host);
        await updateState({ authHosts });
        await pushConfigToPages();
        void broadcastState();
        sendResponse({ success: true, authHosts });
      })
      .catch((error) => sendResponse({ success: false, error: error.message }));
    return true;
  }

  if (message.action === 'setDeepCapture') {
    getState()
      .then(async (state) => {
        const enabled = Boolean(message.enabled);
        await chrome.storage.local.set({ deepCapture: enabled });
        await updateState({
          settings: { ...(state.settings || {}), deepCapture: enabled },
          deepCapture: { ...state.deepCapture, enabled },
        });
        await refreshDeepCapture();
        const next = await getState();
        sendResponse({ success: true, deepCapture: next.deepCapture });
      })
      .catch((error) => sendResponse({ success: false, error: error.message }));
    return true;
  }

  if (message.action === 'updateFrameworkUrl') {
    const check = validateFrameworkUrl(
      message.frameworkUrl || DEFAULT_FRAMEWORK_URL,
      Boolean(message.allowInsecureHttp)
    );
    if (!check.ok) {
      sendResponse({ success: false, error: check.error });
      return false;
    }
    const baseUrl = check.url;
    Promise.all([
      chrome.storage.local.set({
        frameworkUrl: baseUrl,
        [ALLOW_INSECURE_HTTP_KEY]: Boolean(message.allowInsecureHttp),
      }),
      updateState({ apiBase: baseUrl + '/api' }),
      updateAuthState({ apiBase: baseUrl + '/api' }),
    ])
      .then(() => sendResponse({ success: true, frameworkUrl: baseUrl }))
      .catch((error) => sendResponse({ success: false, error: error.message }));
    return true;
  }

  if (message.action === 'startAuthRecording') {
    startAuthRecordingSession(message.recording, message.frameworkUrl)
      .then(sendResponse)
      .catch((error) => sendResponse({ success: false, error: error.message }));
    return true;
  }

  if (message.action === 'stopAuthRecording') {
    unsentStepsWarning()
      .then((error) => (error ? { success: false, error } : stopAuthRecordingSession({ notifyFramework: true })))
      .then(sendResponse)
      .catch((error) => sendResponse({ success: false, error: error.message }));
    return true;
  }

  if (message.action === 'getAuthRecordingState') {
    getAuthState()
      .then((state) => sendResponse({ success: true, state: publicAuthState(state) }))
      .catch((error) => sendResponse({ success: false, error: error.message }));
    return true;
  }

  return false;
});

/* ------------------------------------------------------------------ lifecycle */

// Restore the badge, alarms, and debugger attachments after a worker restart so the runtime state
// matches the real session rather than whatever it happened to be before.
async function restoreRuntimeSurface() {
  await applyBadge();
  // Reload the shipped-blob dedupe set before any flush can run, so a suspend/resume does not
  // re-upload media the framework already holds.
  await loadShippedBlobDigests();
  // The auth-recording adopt poll must run even when NO recording is active here: that is exactly
  // the cold-start case where the operator starts a recording from the framework UI and the
  // extension has to discover and adopt it. Creating this alarm only inside restoreAuthRecording
  // (which early-returns when nothing is active) meant a fresh worker never polled and a UI-started
  // recording captured nothing. It is idempotent to create and the handler is guarded by state.active.
  await chrome.alarms.create(AUTH_DISCOVER_ALARM, { periodInMinutes: 0.5 });
  // Restored first and unconditionally: a recording can be running with no crawl behind it, and the
  // early return below would otherwise leave it without its alarm.
  await restoreAuthRecording();

  const state = await getState();
  if (!state.active) return;

  await chrome.alarms.create(KEEPALIVE_ALARM, { periodInMinutes: 0.5 });
  await pushConfigToPages();
  if (state.deepCapture.enabled) await refreshDeepCapture();
  await flushQueue();
  await sendHeartbeat(true);
}

chrome.runtime.onStartup.addListener(() => void restoreRuntimeSurface());
chrome.runtime.onInstalled.addListener(() => void restoreRuntimeSurface());

// Keep deep capture and the page hooks aligned with where the user actually browsed.
chrome.tabs.onUpdated.addListener((tabId, changeInfo) => {
  if (changeInfo.status !== 'complete' && !changeInfo.url) return;
  void (async () => {
    // The hook may need configuring for either session, including a recording running on its own.
    const config = await buildHookConfig();
    if (config.active) {
      chrome.tabs.sendMessage(tabId, { action: 'hookConfig', config }).catch(() => {});
    }

    const state = await getState();
    if (!state.active) return;

    chrome.tabs.sendMessage(tabId, { action: 'sessionState', state: publicState(state) }).catch(() => {});

    if (state.deepCapture.enabled) await refreshDeepCapture();
  })();
});

chrome.tabs.onRemoved.addListener((tabId) => {
  void detachFromTab(tabId);
});

void restoreRuntimeSurface();

console.log('[MANUAL-CRAWL] Service worker ready (webrequest + page hook + optional deep capture)');
console.log('[AUTH-RECORDING] Recorder ready (independent session, no scope filter)');
