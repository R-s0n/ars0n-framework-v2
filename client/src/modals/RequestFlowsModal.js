import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  AppModal, Button, Callout, EmptyState, FilterBar, FormField, HttpStatusCode, LoadingState, Spin,
  StatusPill, confirmDialog, useTypedForm,
} from '../components/ui';
import RequestFlowChart from '../components/RequestFlowChart';
import BuiltFlowRunMap from '../components/BuiltFlowRunMap';
import { countOf, formatAbsoluteTime } from '../utils/formatters';
import { applyTextEdit } from '../utils/rawRequestText';
import { flowKindOf, flowTitle, givenFlowName, isPlaceholderFlowName } from '../utils/flowNames';

// Request flows: the flows of a target, and what happens when one is run.
//
// A flow is one navigation and everything it pulled: the redirects it followed and the requests the
// page sent, in the order they happened. "Open in Replay requests" is the way to work on one request.
//
// ANY BYTE OF ANY REQUEST IS EDITABLE. Selecting a request loads its raw bytes into an editor, and
// saving creates a new version through /replay-request/{target}/versions. Nothing is overwritten: the
// recorded request is the original, and the picker goes back to every version.
//
// RUNNING. A detected flow is a reading of history without steps of its own, so it runs one way only:
// in the order in which it was recorded. Conditions and branches belong to the builder, and "Edit as
// flow" is the click that gets there. The first click on "Run flow" only asks the server what would be
// sent. The version each request sends is chosen here, shown in that dry run and sent to the server as
// bytes, because sending the original after somebody edited it is the worst outcome available here.
// The results land on the map, and one click brings the recorded statuses back.
//
// A query that the parser cannot read keeps the previous list on screen, so a typing error does not
// look like a search that matched nothing. A failed load of another flow does not leave the previous
// map on screen under the new name.

// Match the Replay Requests capture list: request everything up to the server's scan ceiling so the
// flows list is not paginated. Narrowing is done with the query, not a page cap.
const FLOW_LIMIT = 50000;

// One frozen empty array, so "no flow loaded" hands the chart the same identity every render and it
// does not lay the whole tree out again for nothing.
const EMPTY_LIST = [];

function isBuiltFlow(flow) {
  return flowKindOf(flow) === 'built';
}

/* ------------------------------------------------- has this built flow ever been proved? */

// A BUILT FLOW IS TEXT SOMEBODY WROTE UNTIL IT HAS RUN. Its steps are raw bytes typed or seeded into
// a table; nothing has confirmed the target still answers them, that the placeholders were filled
// in, or that the branch the operator believes in is the branch that fires. The server derives three
// states from two timestamps (server/utils/flowThreatLinks.go, FlowVerificationState) and sends them
// on every built row of GET /replay-request/{target}/flows:
//
//   unverified  no run has ever happened. There is no map because there is nothing to draw.
//   stale       a run happened AND a step has been edited since, so the recorded run describes bytes
//               that are no longer the ones that would be sent. THIS IS THE STATE A SIMPLER DESIGN
//               MISSES: the flow has a run, so it looks proven, and it is not.
//   verified    the newest run is newer than the newest step edit.
//
// Derived server-side against the newest STEP updated_at, NOT request_flows.updated_at: editing a
// step does not bump the parent row, so the parent would report a stale flow as verified.
//
// An OLDER SERVER SENDS NO verification FIELD AT ALL. That is not "unverified" - it is "this build
// does not report it" - and painting an unverified badge off a missing field would accuse every flow
// on a stale deployment. Absent is its own answer and draws nothing.
const VERIFY_UNVERIFIED = 'unverified';
const VERIFY_STALE = 'stale';
const VERIFY_VERIFIED = 'verified';

function verificationOf(flow) {
  if (!flow || !isBuiltFlow(flow)) return '';
  const state = String(flow.verification || '').trim().toLowerCase();
  return (state === VERIFY_UNVERIFIED || state === VERIFY_STALE || state === VERIFY_VERIFIED)
    ? state
    : '';
}

// "Up to date" says that the map shows what the flow does now. It does not say that the run went well:
// a run that failed at its first step is still the newest run. So the run's own outcome stands beside it.
const VERIFY_STATES = {
  [VERIFY_UNVERIFIED]: {
    label: 'Never run', tone: 'off',
    hint: 'Nothing was sent yet, so there is no map.',
  },
  [VERIFY_STALE]: {
    label: 'Out of date', tone: 'warning',
    hint: 'A step was edited after the last run. Run the flow again to update its map.',
  },
  [VERIFY_VERIFIED]: {
    label: 'Up to date', tone: 'neutral',
    hint: 'No step was edited since the last run, so the map shows what the flow does now.',
  },
};

const RUN_OUTCOMES = {
  failed: { label: 'Last run failed', tone: 'danger', hint: 'A condition ended the last run as failed. The map shows where.' },
  stopped: { label: 'Last run stopped', tone: 'neutral', hint: 'A condition ended the last run before the end of the flow.' },
  capped: { label: 'Last run hit a limit', tone: 'warning', hint: 'One of the limits of the flow ended the last run early.' },
};

function runOutcomeOf(flow) {
  if (!flow || !isBuiltFlow(flow)) return null;
  return RUN_OUTCOMES[String(flow.last_run_outcome || '').trim().toLowerCase()] || null;
}

const timeOf = (value) => formatAbsoluteTime(value, { empty: '' });

// The three detection sources a flow can carry, as the backend names them
// (server/utils/flowDetectionActive.go: FlowSourcePassive / FlowSourceActive / FlowSourceBoth).
const SOURCE_PASSIVE = 'passive';
const SOURCE_ACTIVE = 'active';
const SOURCE_BOTH = 'both';

const SOURCES = {
  [SOURCE_PASSIVE]: { label: 'Passive', hint: 'Recorded in your own browser during a manual crawl.' },
  [SOURCE_ACTIVE]: { label: 'Active', hint: 'Sent by the framework while it was looking for flows.' },
  [SOURCE_BOTH]: { label: 'Passive and active', hint: 'Recorded in your browser and also found by the framework.' },
};

/* ------------------------------------------------------------------ running a flow */

// Every URL this modal sends to, built in one place. A previous pass shipped a modal wired to a
// route that did not exist and there was no single line to check it against; this is that line.
//
//   POST /api/replay-request/flow/{flow_id}/run                  dry run and send, per `dry_run`
//   GET  /api/replay-request/flow/{flow_id}/run/{run_id}         progress and per-step results
//   POST /api/replay-request/flow/{flow_id}/run/{run_id}/cancel  stop one in flight
//
// Those three are the contract this modal was written against. If the server answers 404 on any of
// them, the failure is reported with the URL in it rather than as a generic error, so a route
// mismatch reads as a route mismatch.
//
// THE REQUEST BODY, verbatim from DetectedFlowRunOptions in server/utils/detectedFlowRun.go:
//
//   overrides            {capture_id: raw request bytes}. THE ONLY channel for an edited request.
//                        There is no version_id at the far end: the server never reads
//                        replay_request_versions, so bytes an operator edited reach the target
//                        only by being put in here.
//   dry_run              a pointer server-side; omitted means TRUE. Always sent explicitly.
//   include_all          send the subresources the diagram hides
//   stop_on_error, max_steps   not sent; the server's defaults are the ones this screen describes.
// A BUILT flow is not readable through any of the routes above, and that is not a bug to work
// around: /replay-request/flow/{id} decodes its path segment as "<session>~<tab>~<root capture>" and
// answers a UUID with 400 invalid_flow_id (measured against the running server). So a built row is
// read from the BUILDER's own route, and the run controls - which are the detected-flow routes - are
// turned OFF for it rather than left to fail with a decode error the operator cannot act on.
//
//   GET /api/request-flow-builder/flow/{flow_id}   the flow, its steps, and a per-step preview
//   PUT /api/request-flow-builder/flow/{flow_id}   rename; every field is a POINTER, COALESCEd
//
// DELETE on that URL DELETES THE FLOW. It is not the counterpart of the detected flow's
// DELETE .../name, which removes a title, and nothing in this file may wire a "Clear" button to it.
//
// TWO MORE BUILDER ROUTES, and the difference between them is the whole safety story of this screen:
//
//   GET  /api/request-flow-builder/flow/{id}/runs    the stored traces. SENDS NOTHING. This is how a
//                                                    stale flow's map is drawn without touching the
//                                                    engagement: the run already happened and its
//                                                    trace is already recorded.
//   POST /api/request-flow-builder/flow/{id}/replay  SENDS LIVE REQUESTS to the target, following
//                                                    the steps' conditions. Steps that are turned
//                                                    off are skipped and never sent.
const builtFlowURL = (flowId) => `/api/request-flow-builder/flow/${encodeURIComponent(flowId)}`;
const builtRunsURL = (flowId) => `${builtFlowURL(flowId)}/runs?limit=1`;
const builtReplayURL = (flowId) => `${builtFlowURL(flowId)}/replay`;

const runURL = (flowId) => `/api/replay-request/flow/${encodeURIComponent(flowId)}/run`;
const runStatusURL = (flowId, runId) => (
  `/api/replay-request/flow/${encodeURIComponent(flowId)}/run/${encodeURIComponent(runId)}`
);
const runCancelURL = (flowId, runId) => `${runStatusURL(flowId, runId)}/cancel`;

const RUN_POLL_MS = 1000;

const RUN_LIVE_STATUSES = ['pending', 'queued', 'starting', 'running', 'sending', 'cancelling'];
const RUN_TERMINAL_STATUSES = [
  'completed', 'complete', 'finished', 'done', 'succeeded',
  'cancelled', 'canceled', 'aborted', 'stopped', 'error', 'failed', 'capped',
];

// How a step of a run is shown on the map when it has no status code.
const RUN_STATES = {
  pending: { label: 'Waiting', tone: 'off', hint: 'Not sent yet.' },
  running: { label: 'Sending', tone: 'neutral', busy: true, hint: 'Being sent now.' },
  skipped: { label: 'Skipped', tone: 'off', hint: 'The framework does not send this request.' },
  failed: { label: 'Failed', tone: 'danger', hint: 'The request got no response.' },
  never_ran: { label: 'Not reached', tone: 'off', hint: 'The run ended before this request. That does not mean it passed.' },
  sent_no_status: { label: 'Sent, no status', tone: 'warning', hint: 'The request was sent and no status came back.' },
};

function formatBytes(value) {
  const n = Number(value);
  if (!Number.isFinite(n) || n < 0) return null;
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(n < 10240 ? 1 : 0)} KB`;
  return `${(n / (1024 * 1024)).toFixed(1)} MB`;
}

function formatDuration(value) {
  const n = Number(value);
  if (!Number.isFinite(n) || n < 0) return null;
  if (n < 1000) return `${Math.round(n)} ms`;
  return `${(n / 1000).toFixed(1)} s`;
}

// Bytes, not characters. A request whose body is UTF-8 is longer on the wire than it looks in a
// textarea, and Content-Length is the one number in this editor that has to be counted the way the
// server counts it.
function byteLength(text) {
  const s = String(text == null ? '' : text);
  try {
    return new TextEncoder().encode(s).length;
  } catch (err) {
    return s.length;
  }
}

// The request line of raw bytes, and nothing else off them. A built flow's steps carry whole
// requests, headers and all, and the list of steps only ever shows what was sent WHERE: pulling the
// first line keeps an Authorization header out of a summary view nobody asked to see it in.
function requestLineOf(raw) {
  const first = String(raw == null ? '' : raw).split(/\r?\n/)[0] || '';
  const parts = first.trim().split(/\s+/);
  if (parts.length >= 2) return { method: parts[0], path: parts[1] };
  return { method: '', path: '' };
}

// The host out of a base URL, for a built flow, whose summary row carries one the server already
// derived. Falls back to the text it was given rather than to "unknown": a base URL that will not
// parse is still what the flow will be sent at.
function hostLikeOf(url) {
  const text = String(url == null ? '' : url).trim();
  if (!text) return '';
  try {
    return new URL(text).host || text;
  } catch (err) {
    return text;
  }
}

// Pulls a human message out of whatever the framework returned. Handlers answer with {error,message};
// the flows endpoint answers a bad query with its full shape plus `error`.
function errorMessage(data, body, status) {
  if (data && typeof data.message === 'string' && data.message) return data.message;
  if (data && typeof data.error === 'string' && data.error) return data.error;
  if (body && body.length < 400) return body;
  return `Request failed (${status})`;
}

// A 404 without a reason means that this server does not have the route, not that the flow is wrong.
function routeErrorMessage(data, body, status) {
  if (status === 404 && !(data && data.error)) {
    return 'This version of the server cannot do that. Update the framework and try again.';
  }
  return errorMessage(data, body, status);
}

async function requestJSON(url, options) {
  const res = await fetch(url, options);
  const body = await res.text();
  let data = null;
  try {
    data = body ? JSON.parse(body) : null;
  } catch (err) {
    data = null;
  }
  return { ok: res.ok, status: res.status, data, body };
}

// The server's own comparison form (normalizeVersionBytes in replayRequestVersions.go): the line
// endings of the headers unified, and nothing else. The body is compared as it is. Deliberately does
// NOT recompute Content-Length, because a deliberately wrong Content-Length is the entire content of
// a smuggling probe and must count as a change.
function normalizeVersionBytes(raw) {
  const text = String(raw == null ? '' : raw);
  const blank = /\r\n\r\n|\n\n/.exec(text);
  const head = (blank ? text.slice(0, blank.index) : text).replace(/\r\n|\r/g, '\n').replace(/\n+$/, '');
  const body = blank ? text.slice(blank.index + blank[0].length) : '';
  return body ? `${head}\n\n${body}` : head;
}

// Reads the detection source off a flow row, whichever shape the flows endpoint reports it in, and
// returns '' when it reports none. '' means "not reported", never "passive": guessing here would put
// a confident badge on a flow the framework may well have generated itself.
function detectionSourceOf(flow, sourcesById) {
  if (!flow) return '';
  const direct = flow.detection_source || flow.source || '';
  const mapped = sourcesById && flow.id ? sourcesById[flow.id] : '';
  const value = String(direct || mapped || '').trim().toLowerCase();
  if (value === SOURCE_PASSIVE || value === SOURCE_ACTIVE || value === SOURCE_BOTH) return value;
  return '';
}

/* ----------------------------------------------------- versions: what will be sent */

// Versions come back oldest-first within a capture (the API sorts is_original DESC, created_at ASC),
// but a merged-in save has to land in the same order, so this sorts rather than trusting arrival.
function sortVersions(list) {
  return list.slice().sort((a, b) => {
    if (Boolean(a.is_original) !== Boolean(b.is_original)) return a.is_original ? -1 : 1;
    const at = new Date(a.created_at || 0).getTime();
    const bt = new Date(b.created_at || 0).getTime();
    if (at !== bt) return at - bt;
    return String(a.id).localeCompare(String(b.id));
  });
}

function versionsByCapture(list) {
  const map = {};
  (Array.isArray(list) ? list : []).forEach((v) => {
    const cid = v && v.capture_id ? String(v.capture_id) : '';
    if (!cid) return; // typed from scratch, belongs to no capture in any flow
    if (!map[cid]) map[cid] = [];
    map[cid].push(v);
  });
  Object.keys(map).forEach((cid) => { map[cid] = sortVersions(map[cid]); });
  return map;
}

// THE ONE RULE that decides which bytes a step sends, used by the run AND by the editor so the two
// can never disagree on screen:
//
//   1. whatever the operator explicitly picked in the version picker for this request, else
//   2. the NEWEST saved edit, because an operator who edited and moved on meant the edit, else
//   3. the original as captured.
//
// Rule 2 is the important one. Defaulting to the original would mean an operator who edited three
// requests and pressed Run watched the target receive the unedited bytes with nothing on screen
// saying so.
function chooseVersion(list, explicitId) {
  const rows = Array.isArray(list) ? list : [];
  if (explicitId) {
    const picked = rows.find((v) => v && String(v.id) === String(explicitId));
    if (picked) return picked;
  }
  const edits = rows.filter((v) => v && !v.is_original);
  if (edits.length) return edits[edits.length - 1];
  return rows.find((v) => v && v.is_original) || rows[0] || null;
}

/* ------------------------------------------------------------- run result reading */

// Everything below reads the run payload defensively. This modal and the run endpoint were built in
// parallel, so a field this does not recognise must never be quietly rendered as a reassuring
// default: an unrecognised state is shown VERBATIM and an unreadable payload raises a banner saying
// the run is happening but cannot be read here.

function firstOf(obj, keys) {
  for (let i = 0; i < keys.length; i += 1) {
    const v = obj ? obj[keys[i]] : undefined;
    if (v !== undefined && v !== null && v !== '') return v;
  }
  return undefined;
}

const SENT_WORDS = ['sent', 'ok', 'success', 'succeeded', 'done', 'complete', 'completed', 'responded'];
const SKIP_WORDS = ['skipped', 'skip', 'disarmed', 'excluded', 'not_sent', 'refused'];
const FAIL_WORDS = ['failed', 'fail', 'error', 'errored', 'timeout', 'timed_out'];
const RUNNING_WORDS = ['running', 'sending', 'in_flight', 'in_progress', 'active'];
const PENDING_WORDS = ['pending', 'queued', 'waiting', 'not_started', 'planned'];

function normalizeStepState(raw, statusCode) {
  const s = String(raw == null ? '' : raw).trim().toLowerCase();
  if (SENT_WORDS.includes(s)) return 'sent';
  if (SKIP_WORDS.includes(s)) return 'skipped';
  if (FAIL_WORDS.includes(s)) return 'failed';
  if (RUNNING_WORDS.includes(s)) return 'running';
  if (PENDING_WORDS.includes(s) || s === '') {
    // A step with a real status code is a step that was answered, whatever it is still labelled.
    return Number(statusCode) > 0 ? 'sent' : 'pending';
  }
  return s; // unknown. Shown as the server worded it, never mapped onto something calmer.
}

// The first key that holds a real number. `status` is in both this list and the state list below,
// because a server can legitimately call the response code `status` OR call the step's own state
// `status`, and reading one as the other turns every step into a wrong colour. Numbers here, words
// there, and neither list steals from the other.
function numberOf(obj, keys) {
  for (let i = 0; i < keys.length; i += 1) {
    const v = obj ? obj[keys[i]] : undefined;
    if (v === undefined || v === null || v === '') continue;
    const n = Number(v);
    if (Number.isFinite(n)) return n;
  }
  return 0;
}

function stateOf(step, statusCode) {
  // THE RUN ENDPOINT'S OWN SHAPE FIRST. A DetectedFlowRunStep carries no state word at all: it says
  // what happened through will_send, skip_reason, executed and error. Reading only a word left every
  // refused step painted "pending" for the life of the run, and a run that skipped 33 subresources
  // showed 33 requests apparently still queued after it had finished.
  if (step && typeof step.will_send === 'boolean' && !step.will_send && !step.executed) {
    // "not_reached" is the run stopping before it got here. That is not the same thing as a request
    // the plan deliberately left out, and painting them with one word would hide the stop.
    return String(step.skip_reason || '') === 'not_reached' ? 'never_ran' : 'skipped';
  }
  if (step && step.error) return 'failed';
  if (step && step.executed === true) return Number(statusCode) > 0 ? 'sent' : 'running';

  const keys = ['state', 'outcome', 'result', 'step_status', 'status_text', 'status'];
  for (let i = 0; i < keys.length; i += 1) {
    const v = step ? step[keys[i]] : undefined;
    if (v === undefined || v === null || v === '' || typeof v === 'number') continue;
    const text = String(v).trim();
    if (text === '' || /^\d+$/.test(text)) continue;
    return normalizeStepState(text, statusCode);
  }
  return normalizeStepState('', statusCode);
}

// Turns the run payload into { status, steps: [...], byCapture, counts, ... }. `readable` is false
// when there is no per-step array to be found at all, which is a wiring problem the operator has to
// be told about rather than a run with nothing in it.
function readRunPayload(data) {
  const raw = data || {};
  // The run report nests its counts, its caps and its rules under `plan`, and carries the live step
  // list at the top level (the server strips the plan's own copy on the wire so a 50-step flow is
  // not serialised twice on every poll). Both are searched, top level first.
  const planPart = raw.plan && typeof raw.plan === 'object' ? raw.plan : {};
  const status = String(firstOf(raw, ['status', 'state', 'run_status']) || '').trim().toLowerCase();
  const rawSteps = firstOf(raw, ['steps', 'results', 'step_results', 'executions', 'outcomes']);
  const readable = Array.isArray(rawSteps);

  const steps = (readable ? rawSteps : []).map((s, i) => {
    const captureId = String(firstOf(s, [
      'capture_id', 'captureId', 'source_capture_id', 'node_id', 'nodeId', 'id',
    ]) || '');
    const statusCode = numberOf(s, ['status_code', 'statusCode', 'response_status', 'status']);
    return {
      key: `${captureId || 'step'}-${i}`,
      index: numberOf(s, ['index', 'order', 'step_order']) || (i + 1),
      captureId,
      state: stateOf(s, statusCode),
      statusCode,
      durationMs: numberOf(s, ['duration_ms', 'durationMs', 'elapsed_ms']),
      sizeBytes: numberOf(s, ['response_bytes', 'size_bytes', 'response_size', 'size', 'bytes']),
      error: String(firstOf(s, ['error', 'error_message', 'message', 'failure']) || ''),
      // skip_detail is the SENTENCE and skip_reason is the code. The sentence is what an operator
      // can act on, so it is preferred and the code is kept beside it for grouping.
      reason: String(firstOf(s, ['skip_detail', 'reason', 'skip_reason', 'skipped_reason', 'why']) || ''),
      reasonCode: String(firstOf(s, ['skip_reason', 'skipped_reason']) || ''),
      versionId: String(firstOf(s, ['version_id', 'versionId']) || ''),
      method: String(firstOf(s, ['method']) || ''),
      url: String(firstOf(s, ['url', 'path']) || ''),
    };
  });

  // Executions, not definitions. A linear detected-flow run is one execution per request, but if the
  // server ever reports a capture twice the LAST one is the current truth and the repeat is counted
  // so it can be said out loud rather than silently collapsed.
  const byCapture = {};
  let repeats = 0;
  steps.forEach((s) => {
    if (!s.captureId) return;
    if (byCapture[s.captureId]) repeats += 1;
    byCapture[s.captureId] = s;
  });

  const counts = { sent: 0, skipped: 0, failed: 0, running: 0, pending: 0, other: 0 };
  steps.forEach((s) => {
    if (counts[s.state] === undefined) counts.other += 1;
    else counts[s.state] += 1;
  });

  // TWO FIELDS, not one. `stopped_by` is the machine code for the cap that fired
  // (max_executed_steps, per_step_execution_cap, engagement_request_budget, stop_on_error,
  // cancelled) and `stopped_detail` is the sentence that names it in words. The sentence is what
  // gets shown; the code is kept so it can be shown beside it rather than translated here into
  // something the server did not say.
  const stopCode = String(firstOf(raw, [
    'stopped_by', 'stopped_reason', 'stop_reason', 'abort_reason', 'cap_hit', 'halt_reason',
    'ended_reason',
  ]) || '');
  const stopDetail = String(firstOf(raw, ['stopped_detail', 'stop_detail']) || '');
  const stopReason = stopDetail || stopCode;

  return {
    readable,
    status,
    terminal: RUN_TERMINAL_STATUSES.includes(status),
    // A status word neither list recognises is NOT quietly treated as finished. The modal keeps
    // polling and keeps the Send button locked, because concluding "it must be done" and letting a
    // second run start on top of a first is the failure that actually costs something.
    unrecognisedStatus: status !== ''
      && !RUN_LIVE_STATUSES.includes(status)
      && !RUN_TERMINAL_STATUSES.includes(status),
    steps,
    byCapture,
    repeats,
    counts,
    stopReason,
    stopCode,
    // Server-reported totals win over what can be counted from the step list: the server knows about
    // executions this browser may never have polled. The last two live under `plan`.
    sentTotal: Number(firstOf(raw, ['sent', 'requests_sent', 'executed'])),
    skippedTotal: Number(firstOf(planPart, ['skipped', 'skipped_count'])),
    plannedTotal: Number(firstOf(planPart, ['planned', 'request_count', 'total_steps'])),
    startedAt: firstOf(raw, ['started_at', 'startedAt']),
    completedAt: firstOf(raw, ['completed_at', 'finished_at', 'completedAt']),
    lastError: String(firstOf(raw, ['last_error', 'error']) || ''),
  };
}

// The dry run answers in the SAME envelope a real run does: the counts, the caps and the rules sit
// under `plan`, and the ordered step list sits at the top level because the server strips the plan's
// own copy of it on the wire. Flattened once, here, so nothing downstream has to know that.
function readPlanPayload(data) {
  const raw = data || {};
  const planPart = raw.plan && typeof raw.plan === 'object' ? raw.plan : {};
  const steps = Array.isArray(raw.steps) ? raw.steps
    : (Array.isArray(planPart.steps) ? planPart.steps : []);
  return { ...planPart, steps };
}

function elapsedText(startedAt, completedAt, fallbackStartMs) {
  let start = startedAt ? new Date(startedAt).getTime() : NaN;
  if (Number.isNaN(start)) start = fallbackStartMs || NaN;
  if (!start || Number.isNaN(start)) return null;
  let end = completedAt ? new Date(completedAt).getTime() : NaN;
  if (Number.isNaN(end)) end = Date.now();
  if (end < start) return null;
  return formatDuration(end - start);
}

// A code of the server in words. Most of them only need their underscores taken out.
const REASON_WORDS = {
  exclusion: 'excluded by a rule',
  host_excluded: 'the host is excluded',
  no_bytes: 'not fully recorded',
  not_replayable: 'cannot be sent again',
  over_budget: 'over the request limit',
};
const wordsOf = (code) => REASON_WORDS[code] || String(code || '').replace(/_/g, ' ').trim();

const Fact = ({ label, mono, children }) => (
  <>
    <dt>{label}</dt>
    <dd className={mono ? 'af-rq-mono' : undefined}>{children}</dd>
  </>
);

export const RequestFlowsModal = ({
  show,
  handleClose,
  activeTarget,
  onOpenInRepeater,
  onEditAsFlow,
}) => {
  const targetId = activeTarget && activeTarget.id;

  // Flow list.
  const [flowQuery, setFlowQuery] = useState('');
  const [flows, setFlows] = useState([]);
  const [flowSources, setFlowSources] = useState(null);
  const [flowsTotal, setFlowsTotal] = useState(0);
  const [flowsTruncated, setFlowsTruncated] = useState(false);
  const [flowsError, setFlowsError] = useState('');
  const [flowsSearching, setFlowsSearching] = useState(false);
  const [flowsLoaded, setFlowsLoaded] = useState(false);
  // How many of the rows are built flows, and the server's own sentence about why they ignore the
  // query. Carried rather than paraphrased: this screen must not imply a built flow was filtered.
  const [flowsBuiltCount, setFlowsBuiltCount] = useState(0);
  const [flowsBuiltNote, setFlowsBuiltNote] = useState('');
  const flowsSeq = useRef(0);

  // Selected flow and its graph.
  const [selectedFlowId, setSelectedFlowId] = useState(null);
  const [flowDetail, setFlowDetail] = useState(null);
  const [flowDetailError, setFlowDetailError] = useState('');
  const [loadingDetail, setLoadingDetail] = useState(false);
  const [showAllResources, setShowAllResources] = useState(false);
  const [selectedNodeId, setSelectedNodeId] = useState(null);
  const detailSeq = useRef(0);

  // A built flow, read from the builder's route. Held apart from flowDetail because it is a
  // different shape entirely - steps, not a graph of captures - and merging them would let one
  // render as the other.
  const [builtDetail, setBuiltDetail] = useState(null);
  const [builtDetailError, setBuiltDetailError] = useState('');
  const [builtLoading, setBuiltLoading] = useState(false);
  const builtSeq = useRef(0);

  // The run a built flow's map is drawn from, and the state of running one.
  //
  // builtRun is the NEWEST STORED run, read from .../runs. builtRunFresh is set only when THIS
  // session produced it, because a map an operator just watched appear and a map recovered from the
  // database are the same bytes and different facts, and only the first one is proof the flow works
  // right now.
  const [builtRun, setBuiltRun] = useState(null);
  const [builtRunError, setBuiltRunError] = useState('');
  const [builtRunLoading, setBuiltRunLoading] = useState(false);
  const [builtRunFresh, setBuiltRunFresh] = useState(false);
  // The server's own verification word for the flow whose run is loaded. It comes back on the runs
  // response so the map and the badge over it are derived from one function server-side and cannot
  // drift apart; the list row is the fallback for the flow that has not been fetched.
  const [builtRunVerification, setBuiltRunVerification] = useState('');
  const [builtReplaying, setBuiltReplaying] = useState(false);
  const [builtReplayError, setBuiltReplayError] = useState('');
  const builtRunSeq = useRef(0);

  // Which STEP is selected on a built flow's map. Held apart from selectedNodeId on purpose and not
  // as a nicety: selectedNodeId drives the capture editor, which fetches
  // /replay-request/capture/{id}/raw. A step id is not a capture id, so reusing the field would send
  // every click on the map to a detected-flow route with a step's UUID - the exact thing this modal
  // turns its run controls off to avoid, and which a test already pins.
  const [selectedStepId, setSelectedStepId] = useState(null);

  // Which kind is selected, decided from the LIST ROW rather than from either detail response,
  // because it has to be known BEFORE a fetch is chosen: sending a built flow's UUID to the
  // detected-flow route is a guaranteed 400.
  const selectedFlowRow = useMemo(
    () => flows.find((f) => f && f.id === selectedFlowId) || null,
    [flows, selectedFlowId]
  );
  const selectedIsBuilt = Boolean(selectedFlowId) && isBuiltFlow(
    selectedFlowRow || { id: selectedFlowId }
  );

  // Naming the selected flow. A detected flow is derived on every request and stored nowhere except
  // for this name and description, which is why they are edited here rather than anywhere the rest
  // of the flow could be edited: there is nothing else to edit.
  //
  // The drafts are held separately from flowSummary and re-seeded when the selection changes, so that
  // typing in the box never mutates the flow the graph is drawn from and an abandoned edit leaves
  // nothing behind.
  const [nameDraft, setNameDraft, { dirty: nameTyped, load: loadNameDraft }] = useTypedForm('');
  const [descDraft, setDescDraft, { dirty: descTyped, load: loadDescDraft }] = useTypedForm('');
  const [namingSaving, setNamingSaving] = useState(false);
  const [namingError, setNamingError] = useState('');

  // The editor for the selected request.
  const [editorCaptureId, setEditorCaptureId] = useState(null);
  const [editorLoading, setEditorLoading] = useState(false);
  const [editorError, setEditorError] = useState('');
  const [versions, setVersions] = useState([]);
  const [versionsAvailable, setVersionsAvailable] = useState(true);
  const [versionsNote, setVersionsNote] = useState('');
  const [selectedVersionId, setSelectedVersionId] = useState('');
  const [draft, setDraft, { dirty: draftTyped, load: loadDraft }] = useTypedForm('');
  const [baseUrl, setBaseUrl, { dirty: baseUrlTyped, load: loadBaseUrl }] = useTypedForm('');
  const [saving, setSaving] = useState(false);
  const [saveError, setSaveError] = useState('');
  const [saveNotice, setSaveNotice] = useState('');
  const editorSeq = useRef(0);

  // Which bytes each request in the flow will send. `flowVersions` is every version this target has,
  // grouped by capture, so the run can be described without opening each request one at a time.
  // `versionChoice` is only the operator's EXPLICIT picks; everything else falls through to
  // chooseVersion, and the two are kept apart so a default never masquerades as a decision.
  const [flowVersions, setFlowVersions] = useState(null);
  const [flowVersionsError, setFlowVersionsError] = useState('');
  const [versionChoice, setVersionChoice] = useState({});
  // Read by loadEditor, which must not be rebuilt every time an unrelated request's version pick
  // changes: rebuilding it re-runs the load and throws away whatever bytes are in the textarea.
  const versionChoiceRef = useRef({});
  useEffect(() => { versionChoiceRef.current = versionChoice; }, [versionChoice]);

  // The run.
  const [runPanelOpen, setRunPanelOpen] = useState(false);
  const [plan, setPlan] = useState(null);
  const [planKey, setPlanKey] = useState('');
  const [planError, setPlanError] = useState('');
  const [planning, setPlanning] = useState(false);
  const [planShowAllSteps, setPlanShowAllSteps] = useState(false);
  const planSeq = useRef(0);

  const [starting, setStarting] = useState(false);
  const [startError, setStartError] = useState('');
  const [runId, setRunId] = useState('');
  const [runFlowId, setRunFlowId] = useState('');
  const [runFlowLabel, setRunFlowLabel] = useState('');
  const [run, setRun] = useState(null);
  const [runPollError, setRunPollError] = useState('');
  const [graphShowsRun, setGraphShowsRun] = useState(true);
  const [cancelling, setCancelling] = useState(false);
  const [cancelNotice, setCancelNotice] = useState('');
  const runStartedAtRef = useRef(0);

  // Promoting the flow into the builder.
  const [promoting, setPromoting] = useState(false);
  const [promoteError, setPromoteError] = useState('');
  const [promoteNotice, setPromoteNotice] = useState('');

  // Fresh open, fresh state, and the same on a target switch. Every piece of it: a version list left
  // over from another target would offer to parent an edit onto a request from somewhere else.
  useEffect(() => {
    setFlowQuery('');
    setFlows([]);
    setFlowSources(null);
    setFlowsTotal(0);
    setFlowsTruncated(false);
    setFlowsError('');
    setFlowsLoaded(false);
    setFlowsBuiltCount(0);
    setFlowsBuiltNote('');
    setSelectedFlowId(null);
    setFlowDetail(null);
    setFlowDetailError('');
    setBuiltDetail(null);
    setBuiltDetailError('');
    setBuiltLoading(false);
    setShowAllResources(false);
    setSelectedNodeId(null);
    setEditorCaptureId(null);
    setEditorError('');
    setVersions([]);
    setVersionsAvailable(true);
    setVersionsNote('');
    setSelectedVersionId('');
    loadDraft('');
    loadBaseUrl('');
    setSaveError('');
    setSaveNotice('');
    setFlowVersions(null);
    setFlowVersionsError('');
    setVersionChoice({});
    setRunPanelOpen(false);
    setPlan(null);
    setPlanKey('');
    setPlanError('');
    setPlanShowAllSteps(false);
    setStartError('');
    setRunId('');
    setRunFlowId('');
    setRunFlowLabel('');
    setRun(null);
    setRunPollError('');
    setGraphShowsRun(true);
    setPromoteError('');
    setPromoteNotice('');
    runStartedAtRef.current = 0;
  }, [show, targetId]);

  /* ------------------------------------------------------------------ flows */

  const runFlowSearch = useCallback(async (text) => {
    if (!targetId) return;
    const seq = flowsSeq.current + 1;
    flowsSeq.current = seq;
    setFlowsSearching(true);
    try {
      const { ok, status, data, body } = await requestJSON(
        `/api/replay-request/${targetId}/flows?q=${encodeURIComponent(text)}&limit=${FLOW_LIMIT}`
      );
      if (seq !== flowsSeq.current) return;

      // A query the parser cannot read keeps the previous list on screen. Blanking it would make a
      // syntax error look like a search that matched nothing.
      if (!ok) {
        setFlowsError(errorMessage(data, body, status));
        return;
      }
      if (data && typeof data.error === 'string' && data.error) {
        setFlowsError(data.error);
        return;
      }
      const rows = Array.isArray(data && data.flows) ? data.flows : [];
      setFlows(rows);
      setFlowSources(data && typeof data.detection_sources === 'object' ? data.detection_sources : null);
      setFlowsTotal(Number.isFinite(Number(data && data.total)) ? Number(data.total) : rows.length);
      setFlowsTruncated(Boolean(data && data.truncated));
      // built_count is authoritative when the server sends it; counting the rows is the fallback for
      // a build that does not, and the two must not disagree on screen with the note that explains
      // them. Neither is guessed: both count rows the server actually returned.
      setFlowsBuiltCount(
        Number.isFinite(Number(data && data.built_count))
          ? Number(data.built_count)
          : rows.filter(isBuiltFlow).length
      );
      setFlowsBuiltNote(String((data && data.built_note) || ''));
      setFlowsError('');
      setFlowsLoaded(true);
    } catch (err) {
      if (seq === flowsSeq.current) setFlowsError(`Could not reach the framework: ${err.message}`);
    } finally {
      if (seq === flowsSeq.current) setFlowsSearching(false);
    }
  }, [targetId]);

  // Debounced, because the box is a live filter over the whole capture corpus.
  useEffect(() => {
    if (!show || !targetId) return undefined;
    const timer = setTimeout(() => { runFlowSearch(flowQuery); }, 300);
    return () => clearTimeout(timer);
  }, [show, targetId, flowQuery, runFlowSearch]);

  // The graph for the selected flow. No query goes with it: the endpoint has no filter parameter
  // because a partially filtered flow is not the flow.
  //
  // A BUILT flow never reaches this route. It has no captures and no graph, its id is a UUID the
  // route cannot decode, and the graph left over from the previously selected flow is cleared here
  // rather than left on screen pretending to belong to the row that was just clicked.
  useEffect(() => {
    if (!show || !selectedFlowId) return;
    if (selectedIsBuilt) {
      detailSeq.current += 1;
      setFlowDetail(null);
      setFlowDetailError('');
      setLoadingDetail(false);
      return;
    }
    const seq = detailSeq.current + 1;
    detailSeq.current = seq;
    setLoadingDetail(true);
    (async () => {
      try {
        const { ok, status, data, body } = await requestJSON(
          `/api/replay-request/flow/${encodeURIComponent(selectedFlowId)}?show_all=${showAllResources}`
        );
        if (seq !== detailSeq.current) return;

        if (!ok || !data || !Array.isArray(data.nodes)) {
          setFlowDetailError(errorMessage(data, body, status));
          // A failed toggle must not destroy a graph that is already right. A failed load of a
          // DIFFERENT flow must not leave the previous one on screen pretending to be it.
          setFlowDetail((prev) => (
            prev && prev.flow && prev.flow.id === selectedFlowId ? prev : null
          ));
          return;
        }
        setFlowDetail(data);
        setFlowDetailError('');
      } catch (err) {
        if (seq === detailSeq.current) {
          setFlowDetailError(`Could not reach the framework: ${err.message}`);
        }
      } finally {
        if (seq === detailSeq.current) setLoadingDetail(false);
      }
    })();
  }, [show, selectedFlowId, selectedIsBuilt, showAllResources]);

  // The other half of the same selection: a built flow, read from the builder. Its steps are the
  // only thing this modal can honestly say about it, so they are fetched rather than inferred from
  // the list row, which carries a step COUNT and nothing else.
  useEffect(() => {
    if (!show || !selectedFlowId || !selectedIsBuilt) return;
    const seq = builtSeq.current + 1;
    builtSeq.current = seq;
    setBuiltLoading(true);
    (async () => {
      try {
        const { ok, status, data, body } = await requestJSON(builtFlowURL(selectedFlowId));
        if (seq !== builtSeq.current) return;
        if (!ok || !data || !data.flow) {
          setBuiltDetailError(errorMessage(data, body, status));
          setBuiltDetail((prev) => (
            prev && prev.flow && String(prev.flow.id) === String(selectedFlowId) ? prev : null
          ));
          return;
        }
        setBuiltDetail(data);
        setBuiltDetailError('');
      } catch (err) {
        if (seq === builtSeq.current) {
          setBuiltDetailError(`Could not reach the framework: ${err.message}`);
        }
      } finally {
        if (seq === builtSeq.current) setBuiltLoading(false);
      }
    })();
  }, [show, selectedFlowId, selectedIsBuilt]);

  // The stored run behind a built flow's map. Fetched only when the LIST ROW says a run exists,
  // because a flow the server calls "unverified" has nothing to fetch and asking anyway would spend
  // a round trip to be told so on every selection.
  //
  // A build that reports NO verification field at all is fetched: absent means "this server does not
  // say", not "there is no run", and refusing to look would hide every existing map behind a version
  // skew. The endpoint answers with an empty list when there is genuinely nothing, which is cheap and
  // is the truth.
  const selectedRowVerification = verificationOf(selectedFlowRow);
  const selectedRowLastRunId = String((selectedFlowRow && selectedFlowRow.last_run_id) || '');
  useEffect(() => {
    if (!show || !selectedFlowId || !selectedIsBuilt) return;
    if (selectedRowVerification === VERIFY_UNVERIFIED) {
      builtRunSeq.current += 1;
      setBuiltRun(null);
      setBuiltRunError('');
      setBuiltRunVerification(VERIFY_UNVERIFIED);
      setBuiltRunLoading(false);
      return;
    }
    const seq = builtRunSeq.current + 1;
    builtRunSeq.current = seq;
    setBuiltRunLoading(true);
    (async () => {
      try {
        const { ok, status, data, body } = await requestJSON(builtRunsURL(selectedFlowId));
        if (seq !== builtRunSeq.current) return;
        if (!ok || !data || !Array.isArray(data.runs)) {
          // A 404 here is a route this build does not have, not a flow with no runs. Said with the
          // URL in it, the same rule the detected-run routes follow, so a route mismatch reads as a
          // route mismatch rather than as a flow that has never been run.
          setBuiltRunError(status === 404
            ? 'This version of the server cannot show earlier runs. Run the flow to draw its map.'
            : errorMessage(data, body, status));
          setBuiltRun(null);
          return;
        }
        setBuiltRun(data.runs.length > 0 ? data.runs[0] : null);
        setBuiltRunVerification(String(data.verification || '').trim().toLowerCase());
        setBuiltRunError('');
      } catch (err) {
        if (seq === builtRunSeq.current) {
          setBuiltRunError(`Could not reach the framework: ${err.message}`);
        }
      } finally {
        if (seq === builtRunSeq.current) setBuiltRunLoading(false);
      }
    })();
    // Keyed on the two PRIMITIVES that decide whether there is a run to read, never on the row
    // object: setFlows hands back a fresh array on every list fetch, so a row dependency would
    // re-request the trace every time the list refreshed.
  }, [show, selectedFlowId, selectedIsBuilt, selectedRowVerification, selectedRowLastRunId]);

  const requestTyped = draftTyped || baseUrlTyped;
  const typed = requestTyped || nameTyped || descTyped;
  // Another flow, request or version loads its own text over what was typed here.
  const mayReplaceTyped = async (isTyped) => !isTyped || confirmDialog({
    title: 'Discard what you typed?',
    body: 'Your edits here are not saved yet.',
    confirmLabel: 'Discard',
    cancelLabel: 'Keep editing',
  });

  const selectFlow = async (flowId) => {
    if (flowId === selectedFlowId || !await mayReplaceTyped(typed)) return;
    setSelectedFlowId(flowId);
    setSelectedNodeId(null);
    setSelectedStepId(null);
    setFlowDetailError('');
    // Cleared on every selection, not just a built one: a built flow's steps left on screen under a
    // detected flow's name would be the same lie in the other direction.
    setBuiltDetail(null);
    setBuiltDetailError('');
    // The run, and everything derived from it, belongs to the flow that produced it. A map left on
    // screen under another flow's name is the same lie the built/detected clearing above prevents.
    builtRunSeq.current += 1;
    setBuiltRun(null);
    setBuiltRunError('');
    setBuiltRunFresh(false);
    setBuiltRunVerification('');
    setBuiltReplayError('');
    // The plan belongs to the flow it was computed for. Carrying it across would put a request count
    // for one flow under the Send button of another.
    setPlan(null);
    setPlanKey('');
    setPlanError('');
    setPlanShowAllSteps(false);
    setStartError('');
    setRunPanelOpen(false);
    setPromoteError('');
    setPromoteNotice('');
  };

  /* --------------------------------------------------------------- versions */

  // Every version this target has, in one call. The endpoint returns the whole set when it is asked
  // without a capture_id, which is what makes "which bytes will each of these 20 requests send" a
  // question answerable before the run rather than one request at a time.
  const loadFlowVersions = useCallback(async () => {
    if (!targetId) return;
    try {
      const { ok, status, data, body } = await requestJSON(
        `/api/replay-request/${targetId}/versions`
      );
      if (!ok || !data || !Array.isArray(data.versions)) {
        setFlowVersions({ byCapture: {}, count: 0 });
        setFlowVersionsError(errorMessage(data, body, status));
        return;
      }
      setFlowVersions({ byCapture: versionsByCapture(data.versions), count: data.versions.length });
      setFlowVersionsError('');
    } catch (err) {
      setFlowVersions({ byCapture: {}, count: 0 });
      setFlowVersionsError(`Could not read your saved edits: ${err.message}`);
    }
  }, [targetId]);

  useEffect(() => {
    if (!show || !targetId) return;
    loadFlowVersions();
  }, [show, targetId, loadFlowVersions]);

  // Folds a version list for one capture into the target-wide map, so the editor and the run never
  // hold two different opinions about what exists.
  const mergeVersions = useCallback((captureId, list) => {
    setFlowVersions((prev) => {
      const byCapture = { ...((prev && prev.byCapture) || {}) };
      byCapture[String(captureId)] = sortVersions(Array.isArray(list) ? list : []);
      let count = 0;
      Object.keys(byCapture).forEach((k) => { count += byCapture[k].length; });
      return { byCapture, count };
    });
  }, []);

  /* ----------------------------------------------------------------- editor */

  // Loads the selected request's bytes and its version tree together.
  //
  // The GET on /versions is not a read-only call by accident of implementation: it MATERIALISES the
  // capture's original if it does not exist yet, which is how the immutable "this is what the target
  // actually sent" row comes into being. That is why the editor asks for it on selection rather than
  // on the first save.
  const loadEditor = useCallback(async (captureId) => {
    if (!targetId || !captureId) return;
    const seq = editorSeq.current + 1;
    editorSeq.current = seq;

    setEditorLoading(true);
    setEditorError('');
    setSaveError('');
    setSaveNotice('');
    setVersionsNote('');

    let rawResult = null;
    let versionResult = null;
    try {
      [rawResult, versionResult] = await Promise.all([
        requestJSON(`/api/replay-request/capture/${encodeURIComponent(captureId)}/raw`),
        requestJSON(`/api/replay-request/${targetId}/versions?capture_id=${encodeURIComponent(captureId)}`),
      ]);
    } catch (err) {
      if (seq !== editorSeq.current) return;
      setEditorError(`Could not reach the framework: ${err.message}`);
      setEditorLoading(false);
      return;
    }
    if (seq !== editorSeq.current) return;

    if (!rawResult.ok || !rawResult.data) {
      setEditorError(errorMessage(rawResult.data, rawResult.body, rawResult.status));
      setVersions([]);
      setSelectedVersionId('');
      loadDraft('');
      loadBaseUrl('');
      setEditorLoading(false);
      return;
    }

    const capture = rawResult.data;
    let list = [];
    let available = true;
    let note = '';

    if (versionResult.ok && versionResult.data && Array.isArray(versionResult.data.versions)) {
      list = sortVersions(versionResult.data.versions);
      mergeVersions(captureId, list);
    } else if (versionResult.status === 404 && !(versionResult.data && versionResult.data.error)) {
      // The route is not registered on this build. Said plainly, because "Request failed (404)" over
      // an editor reads as "your request is broken" rather than "this server cannot save versions".
      available = false;
      note = 'This version of the server cannot save edits here. You can still read and copy the request.';
    } else {
      available = false;
      note = `The version list could not be read: ${errorMessage(versionResult.data, versionResult.body, versionResult.status)}`;
    }

    // Opens on the version THE RUN WOULD SEND, not unconditionally on the original. The editor and
    // the run share chooseVersion for exactly this reason: an editor sitting on "Original" while the
    // run is about to send an edit is a screen that lies about what will happen.
    const start = chooseVersion(list, versionChoiceRef.current[String(captureId)]) || null;

    setVersions(list);
    setVersionsAvailable(available);
    setVersionsNote(note);
    setSelectedVersionId(start ? String(start.id) : '');
    // Falls back to the capture's own bytes whenever there is no version row to start from, so the
    // editor is never empty for a request the graph is displaying.
    loadDraft(start ? String(start.raw_request || '') : String(capture.raw_request || ''));
    loadBaseUrl(start ? String(start.base_url || '') : String(capture.base_url || ''));
    setEditorLoading(false);
  }, [targetId, mergeVersions, loadDraft, loadBaseUrl]);

  // Selection drives the editor. Cleared rather than left stale when nothing is selected: an editor
  // still holding the previous request's bytes would save an edit onto the wrong capture.
  useEffect(() => {
    if (!show) return;
    const id = selectedNodeId ? String(selectedNodeId) : null;
    setEditorCaptureId(id);
    if (!id) {
      editorSeq.current += 1;
      setEditorLoading(false);
      setEditorError('');
      setVersions([]);
      setVersionsAvailable(true);
      setVersionsNote('');
      setSelectedVersionId('');
      loadDraft('');
      loadBaseUrl('');
      setSaveError('');
      setSaveNotice('');
      return;
    }
    loadEditor(id);
  }, [show, selectedNodeId, loadEditor, loadDraft, loadBaseUrl]);

  const selectedVersion = useMemo(() => (
    versions.find((v) => v && String(v.id) === String(selectedVersionId)) || null
  ), [versions, selectedVersionId]);

  // Same rule the server applies when it refuses a duplicate row: bytes compared in normalised form,
  // base_url compared trimmed. Computed here so an unchanged request never travels to the API just to
  // come back as a 409 the operator has to read.
  const dirty = useMemo(() => {
    if (!selectedVersion) return String(draft || '').trim() !== '';
    return normalizeVersionBytes(draft) !== normalizeVersionBytes(selectedVersion.raw_request)
      || String(baseUrl || '').trim() !== String(selectedVersion.base_url || '').trim();
  }, [draft, baseUrl, selectedVersion]);

  // Picking a version is a DECISION about what the run sends, not just about what is on screen, so it
  // is recorded in versionChoice and it invalidates any plan computed before it.
  const pickVersion = async (versionId) => {
    const next = versions.find((v) => v && String(v.id) === String(versionId));
    if (!next || !await mayReplaceTyped(requestTyped)) return;
    setSelectedVersionId(String(next.id));
    loadDraft(String(next.raw_request || ''));
    loadBaseUrl(String(next.base_url || ''));
    setSaveError('');
    setSaveNotice('');
    if (editorCaptureId) {
      setVersionChoice((prev) => ({ ...prev, [String(editorCaptureId)]: String(next.id) }));
    }
  };

  const revertDraft = () => {
    if (!selectedVersion) return;
    loadDraft(String(selectedVersion.raw_request || ''));
    loadBaseUrl(String(selectedVersion.base_url || ''));
    setSaveError('');
    setSaveNotice('');
  };

  // Save is always "save as a new version", never an overwrite. The version it was edited from is
  // sent as parent_version_id, so the history stays a tree and the original stays reachable. The
  // server generates the label from the diff; nothing is invented here.
  const saveVersion = async () => {
    if (!targetId || !editorCaptureId || saving) return;
    setSaving(true);
    setSaveError('');
    setSaveNotice('');
    try {
      const { ok, status, data, body } = await requestJSON(
        `/api/replay-request/${targetId}/versions`,
        {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            capture_id: editorCaptureId,
            parent_version_id: selectedVersionId || '',
            raw_request: draft,
            base_url: baseUrl,
          }),
        }
      );

      if (ok && data && data.id) {
        const next = sortVersions([
          ...versions.filter((v) => v && String(v.id) !== String(data.id)),
          data,
        ]);
        setVersions(next);
        setSelectedVersionId(String(data.id));
        loadDraft(String(data.raw_request || ''));
        loadBaseUrl(String(data.base_url || ''));
        // A saved edit is what the run must send, and the plan on screen was computed before it
        // existed. Both facts recorded here, in one place.
        mergeVersions(editorCaptureId, next);
        setVersionChoice((prev) => ({ ...prev, [String(editorCaptureId)]: String(data.id) }));
        setSaveNotice(`Saved as "${data.label || 'edited'}". A run of this flow now sends this version.`);
        return;
      }

      // 409 identical_to_parent is not a failure and must not read like one. The operator's bytes are
      // already saved, under the version they were edited from, and that version is selected for them.
      if (status === 409 && data && data.error === 'identical_to_parent') {
        setSaveNotice(data.message || 'Nothing changed, so no new version was saved.');
        if (data.existing && data.existing.id) {
          const next = sortVersions(
            versions.some((v) => v && String(v.id) === String(data.existing.id))
              ? versions
              : [...versions, data.existing]
          );
          setVersions(next);
          setSelectedVersionId(String(data.existing.id));
          loadDraft(String(data.existing.raw_request || ''));
          loadBaseUrl(String(data.existing.base_url || ''));
          mergeVersions(editorCaptureId, next);
          setVersionChoice((prev) => ({ ...prev, [String(editorCaptureId)]: String(data.existing.id) }));
        }
        return;
      }

      setSaveError(errorMessage(data, body, status));
    } catch (err) {
      setSaveError(`Could not reach the framework: ${err.message}`);
    } finally {
      setSaving(false);
    }
  };

  /* ------------------------------------------------------------------ derived */

  // Memoised off flowDetail rather than rebuilt inline, so a re-render for an unrelated reason
  // cannot hand the chart new array identities and make it lay the whole tree out again.
  const nodes = useMemo(() => (
    flowDetail && Array.isArray(flowDetail.nodes) ? flowDetail.nodes : EMPTY_LIST
  ), [flowDetail]);
  const edges = useMemo(() => (
    flowDetail && Array.isArray(flowDetail.edges) ? flowDetail.edges : EMPTY_LIST
  ), [flowDetail]);
  const flowSummary = (flowDetail && flowDetail.flow) || null;

  // NAMING WORKS ON BOTH KINDS, THROUGH TWO DIFFERENT ROUTES.
  //
  //   detected   PUT /api/replay-request/flow/{id}/name   name and description live in
  //              detected_flow_names and are the ONLY stored thing about the flow.
  //   built      PUT /api/request-flow-builder/flow/{id}  name and description are columns on
  //              request_flows, beside the steps.
  //
  // The stored name comes from the DETAIL response in both cases, never from the list row: the list
  // fills an unnamed flow's title in with a placeholder, and seeding the box from that would let an
  // operator press Save and store "(Automated Flow Detected)" as a name somebody chose.
  const builtFlow = (builtDetail && builtDetail.flow) || null;
  const namedFlowId = selectedIsBuilt
    ? (builtFlow ? String(builtFlow.id) : null)
    : (flowSummary ? flowSummary.id : null);
  const namingSource = selectedIsBuilt ? builtFlow : flowSummary;

  const savedName = (namingSource && !isPlaceholderFlowName(namingSource.name)
    ? String(namingSource.name || '')
    : '').trim();
  const savedDesc = String((namingSource && namingSource.description) || '').trim();

  // Re-seed the name and description boxes from whichever flow is now selected. Keyed on the flow id
  // rather than on the summary itself, so that redrawing the graph (toggling show_all, for instance)
  // does not throw away something half-typed.
  useEffect(() => {
    loadNameDraft(savedName);
    loadDescDraft(savedDesc);
    setNamingError('');
    // savedName/savedDesc are intentionally not dependencies; see above.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [namedFlowId]);

  const nameChanged = nameDraft.trim() !== savedName;
  const descChanged = descDraft.trim() !== savedDesc;
  const namingDirty = nameChanged || descChanged;

  // Writes the name into BOTH the detail and the list row. The left column is what the operator is
  // naming the flow for, so leaving it showing the old title until the next refetch would make the
  // save look like it had not worked. A CLEARED name puts the server's placeholder back in the list
  // rather than an empty title, because that is what a refetch would show.
  const applyNamingLocally = useCallback((name, description) => {
    setFlowDetail((prev) => (
      prev && prev.flow ? { ...prev, flow: { ...prev.flow, name, description } } : prev
    ));
    setBuiltDetail((prev) => (
      prev && prev.flow ? { ...prev, flow: { ...prev.flow, name, description } } : prev
    ));
    setFlows((prev) => prev.map((f) => (
      f && f.id === namedFlowId
        ? { ...f, name, description }
        : f
    )));
  }, [namedFlowId]);

  // ONLY THE FIELDS THAT CHANGED ARE SENT. Both fields are POINTERS on both routes, so a payload
  // that carries a field the operator did not touch writes that field anyway - which turns a rename
  // into a silent wipe of the description a moment after somebody else edited it. This project has
  // already lost columns to exactly that shape of partial update.
  const saveFlowName = useCallback(async () => {
    if (!namedFlowId) return;
    const name = nameDraft.trim();
    const description = descDraft.trim();
    if (!name) {
      setNamingError(selectedIsBuilt
        ? 'A built flow needs a name.'
        : 'Type a name first. To remove the name, use Clear.');
      return;
    }
    const payload = {};
    if (name !== savedName) payload.name = name;
    if (description !== savedDesc) payload.description = description;
    if (Object.keys(payload).length === 0) return;
    // A description-only change on a flow with no stored name would be refused with name_required,
    // because a description has to hang off a title. Send the name too in that one case: it is not
    // an untouched field, it is the name being set for the first time.
    if (payload.description !== undefined && payload.name === undefined && !savedName) {
      payload.name = name;
    }

    setNamingSaving(true);
    setNamingError('');
    try {
      const url = selectedIsBuilt
        ? builtFlowURL(namedFlowId)
        : `/api/replay-request/flow/${encodeURIComponent(namedFlowId)}/name`;
      const res = await fetch(url, {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload),
      });
      const data = await res.json().catch(() => null);
      if (!res.ok) {
        setNamingError((data && (data.message || data.error)) || `Save failed (${res.status}).`);
        return;
      }
      // The server echoes both fields whichever route answered. Falling back to what is on screen
      // rather than to '' matters: a response missing a field must not blank the local copy of it.
      const savedNameBack = data && typeof data.name === 'string' ? data.name : name;
      const savedDescBack = data && typeof data.description === 'string' ? data.description : description;
      applyNamingLocally(savedNameBack, savedDescBack);
      loadNameDraft(savedNameBack);
      loadDescDraft(savedDescBack);
    } catch (err) {
      setNamingError(`Could not reach the framework: ${err.message}`);
    } finally {
      setNamingSaving(false);
    }
  }, [namedFlowId, selectedIsBuilt, nameDraft, descDraft, savedName, savedDesc, applyNamingLocally, loadNameDraft, loadDescDraft]);

  // Detected flows only, and deliberately so. DELETE on the detected route removes a NAME; DELETE on
  // the builder route removes the FLOW AND ITS STEPS. Pointing one button at both would make "clear
  // the title" destroy an operator's work, so the button is not rendered for a built flow at all.
  const clearFlowName = useCallback(async () => {
    if (!namedFlowId || selectedIsBuilt) return;
    setNamingSaving(true);
    setNamingError('');
    try {
      const res = await fetch(
        `/api/replay-request/flow/${encodeURIComponent(namedFlowId)}/name`,
        { method: 'DELETE' }
      );
      const data = await res.json().catch(() => null);
      if (!res.ok) {
        setNamingError((data && (data.message || data.error)) || `Could not clear (${res.status}).`);
        return;
      }
      loadNameDraft('');
      loadDescDraft('');
      applyNamingLocally('', '');
    } catch (err) {
      setNamingError(`Could not reach the framework: ${err.message}`);
    } finally {
      setNamingSaving(false);
    }
  }, [namedFlowId, selectedIsBuilt, applyNamingLocally]);

  const selectedNode = useMemo(() => {
    if (!selectedNodeId) return null;
    return nodes.find((n) => n && String(n.id) === String(selectedNodeId)) || null;
  }, [nodes, selectedNodeId]);

  const selectedFlowSource = useMemo(() => {
    const row = flows.find((f) => f && f.id === selectedFlowId);
    return detectionSourceOf(row, flowSources);
  }, [flows, flowSources, selectedFlowId]);

  // How many built flows are in each verification state, counted over the ROWS THAT REPORTED ONE.
  // `reported` is deliberately not flowsBuiltCount: a build whose flows endpoint sends no
  // verification field would otherwise have every built flow counted as unverified and the summary
  // would accuse the whole list of never having been run. See counts-that-are-not-counts: a number
  // named like a total that is really something else is how a screen lies with arithmetic.
  const builtVerificationTally = useMemo(() => {
    const tally = { reported: 0, unverified: 0, stale: 0, verified: 0 };
    flows.forEach((flow) => {
      const state = verificationOf(flow);
      if (!state) return;
      tally.reported += 1;
      tally[state] += 1;
    });
    return tally;
  }, [flows]);

  /* ------------------------------------------------- what this run would send */

  // Per node: which version its bytes come from, and whether that is an edit or the capture.
  const sendPlan = useMemo(() => {
    const byCapture = (flowVersions && flowVersions.byCapture) || {};
    return nodes.map((node) => {
      const captureId = String(node.id);
      const list = byCapture[captureId] || [];
      const chosen = chooseVersion(list, versionChoice[captureId]);
      const edited = Boolean(chosen && !chosen.is_original);
      return {
        captureId,
        node,
        version: chosen,
        versionId: chosen ? String(chosen.id) : '',
        edited,
        explicit: Boolean(versionChoice[captureId]),
      };
    });
  }, [nodes, flowVersions, versionChoice]);

  const sendPlanByCapture = useMemo(() => {
    const map = {};
    sendPlan.forEach((row) => { map[row.captureId] = row; });
    return map;
  }, [sendPlan]);

  const editedCount = useMemo(
    () => sendPlan.filter((row) => row.edited).length,
    [sendPlan]
  );

  // The identity of everything that decides what a run would do. The Send button is only unlocked
  // for a plan whose key matches this, which is what makes "edit a request after the dry run" put
  // the gate back up instead of sending bytes nobody previewed.
  const configKey = useMemo(() => JSON.stringify({
    flow: selectedFlowId || '',
    all: Boolean(showAllResources),
    steps: sendPlan.map((row) => `${row.captureId}:${row.versionId}`),
  }), [selectedFlowId, showAllResources, sendPlan]);

  // THE ONLY WAY AN EDIT REACHES THE TARGET.
  //
  // The run endpoint takes `overrides`, a map of capture id to the raw bytes to send, and it reads
  // nothing else: it never looks at replay_request_versions and there is no version_id at the far
  // end. So the chosen version's bytes are sent here in full. A request with no saved edit is left
  // out entirely, which is not a shortcut - the server then sends the capture's own bytes, and those
  // are the same bytes.
  //
  // An empty edit is passed through rather than filtered out. The server answers it with a 400 that
  // names the capture, which is the right outcome: dropping it would silently send the recording in
  // place of what the operator wrote.
  const overridesPayload = useMemo(() => {
    const out = {};
    sendPlan.forEach((row) => {
      if (!row.edited || !row.version) return;
      out[row.captureId] = String(row.version.raw_request == null ? '' : row.version.raw_request);
    });
    return out;
  }, [sendPlan]);

  /* ------------------------------------------------------------- the dry run */

  const runDryRun = useCallback(async () => {
    if (!selectedFlowId) return;
    const key = configKey;
    const seq = planSeq.current + 1;
    planSeq.current = seq;
    setPlanning(true);
    setPlanError('');
    try {
      const url = runURL(selectedFlowId);
      const { ok, status, data, body } = await requestJSON(url, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          dry_run: true,
          include_all: Boolean(showAllResources),
          overrides: overridesPayload,
        }),
      });
      if (seq !== planSeq.current) return;
      if (!ok || !data) {
        // The plan is dropped, not kept and re-labelled. A refused configuration has no plan, and
        // leaving the last one on screen next to a disabled button invites the operator to believe
        // they are looking at what would be sent.
        setPlan(null);
        setPlanKey('');
        setPlanError(routeErrorMessage(data, body, status));
        return;
      }
      setPlan(readPlanPayload(data));
      setPlanKey(key);
      setPlanError('');
      setPlanShowAllSteps(false);
    } catch (err) {
      if (seq === planSeq.current) {
        setPlan(null);
        setPlanKey('');
        setPlanError(`Could not reach the framework: ${err.message}`);
      }
    } finally {
      if (seq === planSeq.current) setPlanning(false);
    }
  }, [selectedFlowId, showAllResources, overridesPayload, configKey]);

  // Opening the run panel IS the dry run. There is no path through this modal that starts by
  // sending, and the button that opens the panel is not the button that sends.
  const openRunPanel = () => {
    if (!selectedFlowId) return;
    setRunPanelOpen(true);
    setStartError('');
    // Picks up edits saved from anywhere else since this modal opened, so the plan describes the
    // bytes that exist now.
    loadFlowVersions();
    runDryRun();
  };

  // Any change to the configuration invalidates the plan, exactly as it does in Detect Flows.
  const planIsForThisConfig = Boolean(plan) && planKey === configKey;

  // The count of requests the run would send. Read from the plan when the server reports one, and
  // otherwise not invented: an unknown count shows as unknown rather than as the node count, which
  // would be this modal guessing on the server's behalf.
  const plannedCount = useMemo(() => {
    if (!plan) return null;
    const n = Number(firstOf(plan, ['request_count', 'planned', 'will_send', 'send_count']));
    return Number.isFinite(n) ? n : null;
  }, [plan]);

  const planSteps = useMemo(() => {
    if (!plan) return [];
    const rows = firstOf(plan, ['steps', 'targets', 'requests', 'plan']);
    if (!Array.isArray(rows)) return [];
    return rows.map((s, i) => {
      const captureId = String(firstOf(s, ['capture_id', 'captureId', 'node_id', 'id']) || '');
      const skipReason = String(firstOf(s, ['skip_reason', 'skipped_reason', 'reason']) || '');
      const willSend = (() => {
        const explicit = firstOf(s, ['will_send', 'send', 'enabled']);
        if (typeof explicit === 'boolean') return explicit;
        const skipped = firstOf(s, ['skipped', 'skip']);
        if (typeof skipped === 'boolean') return !skipped;
        return skipReason === '';
      })();
      return {
        key: `${captureId || 'plan'}-${i}`,
        index: Number(firstOf(s, ['order', 'index', 'step_order'])) || (i + 1),
        captureId,
        method: String(firstOf(s, ['method']) || ''),
        url: String(firstOf(s, ['url', 'path']) || ''),
        willSend,
        skipReason,
        // The code says which rule refused it; the sentence says why, and the server writes one for
        // every single skip. Both are carried so the row can be short and its tooltip complete.
        skipDetail: String(firstOf(s, ['skip_detail', 'skip_pattern']) || ''),
      };
    });
  }, [plan]);

  const planSkipped = useMemo(() => planSteps.filter((s) => !s.willSend), [planSteps]);

  const planSkippedByCapture = useMemo(() => {
    const map = {};
    planSkipped.forEach((s) => { if (s.captureId) map[s.captureId] = s; });
    return map;
  }, [planSkipped]);

  // The caps the server will actually judge this run against. `step_budget` is its name for the
  // executed-step budget; `budget_source` says WHOSE number it is, which matters because "default"
  // and "engagement" call for different actions from the operator when a run stops on it.
  //
  // There is no per-step cap or retry cap here on purpose: a detected flow is linear, so those are 1
  // and 0 and the server does not report them. They read as null and are not rendered, rather than
  // being invented from the builder's numbers, which belong to a different runner.
  const planCaps = useMemo(() => {
    if (!plan) return null;
    const maxSteps = Number(firstOf(plan, ['step_budget', 'max_executed_steps', 'max_steps']));
    const perStep = Number(firstOf(plan, ['per_step_execution_cap', 'max_per_step_executions', 'per_step_cap']));
    const retries = Number(firstOf(plan, ['max_retries', 'retry_cap']));
    const rps = Number(firstOf(plan, ['rps', 'requests_per_second']));
    const timeout = Number(firstOf(plan, ['timeout_s', 'timeout_seconds']));
    const seconds = Number(firstOf(plan, ['estimated_seconds', 'eta_seconds']));
    return {
      maxSteps: Number.isFinite(maxSteps) ? maxSteps : null,
      budgetSource: String(firstOf(plan, ['budget_source']) || ''),
      perStep: Number.isFinite(perStep) ? perStep : null,
      retries: Number.isFinite(retries) ? retries : null,
      rps: Number.isFinite(rps) ? rps : null,
      timeout: Number.isFinite(timeout) ? timeout : null,
      seconds: Number.isFinite(seconds) ? seconds : null,
    };
  }, [plan]);

  /* -------------------------------------------------------------- sending it */

  // Live means "started and not known to have finished". Deliberately NOT "the status word is in the
  // live list": a status this modal does not recognise leaves the run treated as running, so an
  // unknown word can never unlock the Send button underneath a run that is still going.
  const runIsLive = Boolean(runId) && !(run && run.terminal);

  // Send is pressable without a preview. The dry run stays one click away and the panel opens on it,
  // which is where its value is; making it a gate added a ceremony and no protection, since the
  // server judges every step again at send time from the same function the preview called.
  //
  // What still blocks: no flow chosen, and a run already in flight. Both are states in which there
  // is nothing coherent to send.
  const gateReason = useMemo(() => {
    if (!selectedFlowId) return 'Pick a flow first.';
    if (runIsLive) {
      return runFlowId && runFlowId !== selectedFlowId
        ? 'A run is already in progress on another flow. Wait for it to finish.'
        : 'A run is already in progress.';
    }
    return '';
  }, [selectedFlowId, runIsLive, runFlowId]);

  const canSend = gateReason === '' && !starting;

  const startRun = async () => {
    if (!canSend || !selectedFlowId) return;
    setStarting(true);
    setStartError('');
    setRunPollError('');
    setCancelNotice('');
    try {
      const url = runURL(selectedFlowId);
      const { ok, status, data, body } = await requestJSON(url, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          dry_run: false,
          include_all: Boolean(showAllResources),
          overrides: overridesPayload,
        }),
      });
      const id = data ? String(firstOf(data, ['run_id', 'runId', 'id']) || '') : '';
      if (!ok || !id) {
        setStartError(
          ok
            ? 'The server did not say which run it started, so its progress cannot be shown. The requests '
              + 'may have been sent. Check the target before you run the flow again.'
            : routeErrorMessage(data, body, status)
        );
        return;
      }
      runStartedAtRef.current = Date.now();
      setRunId(id);
      setRunFlowId(selectedFlowId);
      setRunFlowLabel(flowTitle(flowSummary));
      setGraphShowsRun(true);
      // The 202 is an acknowledgement, not a result set. It is seeded with an EMPTY step list rather
      // than with whatever it happened to contain, so "no per-step list came back" cannot fire as a
      // wiring warning one tick after starting a run that simply has no results yet. The poll below
      // fires immediately and replaces this.
      setRun(readRunPayload({
        ...data,
        status: firstOf(data, ['status', 'state']) || 'running',
        steps: Array.isArray(firstOf(data, ['steps', 'results', 'step_results'])) ? data.steps : [],
      }));
    } catch (err) {
      setStartError(`Could not reach the framework: ${err.message}`);
    } finally {
      setStarting(false);
    }
  };

  // STOPPING A RUN IN FLIGHT.
  //
  // A run of a real flow is a sequence of requests to a live bug bounty target, paced at the
  // programme's rate, and it can be forty of them. Without this the operator who sees something
  // worth acting on at request three has no way to stop it from the screen that started it, and
  // closing the modal does not help: the run is on the server.
  //
  // The steps already sent are KEPT, which is the server's behaviour and worth saying: cancel is
  // usually pressed because something worth reading just appeared.
  const cancelRun = async () => {
    if (!runId || !runFlowId || cancelling) return;
    setCancelling(true);
    setCancelNotice('');
    try {
      const url = runCancelURL(runFlowId, runId);
      const { ok, status, data, body } = await requestJSON(url, { method: 'POST' });
      if (!ok) {
        setRunPollError(routeErrorMessage(data, body, status));
        return;
      }
      setCancelNotice((data && data.message)
        || 'Cancelling. The steps already sent are kept.');
    } catch (err) {
      setRunPollError(`Could not reach the framework: ${err.message}`);
    } finally {
      setCancelling(false);
    }
  };

  // Whether the run has finished, in a ref rather than read out of state inside the poll. `run` is a
  // new object on every tick, so an effect that depended on it would re-run, fire an immediate poll,
  // set state, and re-run again: a tight request loop against the framework, which is exactly the
  // shape of thing the caps in this feature exist to prevent.
  const runTerminalRef = useRef(false);
  useEffect(() => { runTerminalRef.current = Boolean(run && run.terminal); }, [run]);

  // Polls until the server calls it terminal. Keeps polling even if the operator selects a different
  // flow: the run exists on the server whatever this browser is looking at, and dropping the poll
  // would leave it finishing unobserved.
  useEffect(() => {
    if (!show || !runId || !runFlowId) return undefined;
    let stopped = false;
    let timer = null;
    const tick = async () => {
      if (stopped) return;
      try {
        const url = runStatusURL(runFlowId, runId);
        const { ok, status, data, body } = await requestJSON(url);
        if (stopped) return;
        if (!ok || !data) {
          setRunPollError(routeErrorMessage(data, body, status));
          return;
        }
        setRunPollError('');
        setRun(readRunPayload(data));
      } catch (err) {
        if (!stopped) setRunPollError(`Could not reach the framework: ${err.message}`);
      }
    };
    tick();
    timer = setInterval(() => {
      if (runTerminalRef.current) {
        clearInterval(timer);
        return;
      }
      tick();
    }, RUN_POLL_MS);
    return () => { stopped = true; clearInterval(timer); };
  }, [show, runId, runFlowId]);

  const runOnThisFlow = Boolean(runId) && runFlowId === selectedFlowId;

  // A terminal run that left requests THE PLAN SAID IT WOULD SEND unattempted, with no reason given.
  // This is the case the whole run panel exists to refuse to paper over: "flow ended" with nothing
  // said is how an operator concludes the target is broken when it was their own flow that stopped.
  //
  // Counted against the plan's own will-send list, never against every node in the graph. A flow
  // whose subresources were legitimately never in the run would otherwise raise this alarm on every
  // single run, and an alarm that fires every time is one nobody reads.
  const unexplainedStop = useMemo(() => {
    if (!run || !run.terminal || !run.readable || run.stopReason) return 0;
    const neverReported = planSteps.length
      ? planSteps.filter((s) => s.willSend && s.captureId && !run.byCapture[s.captureId]).length
      : 0;
    return run.counts.pending + neverReported;
  }, [run, planSteps]);

  /* ------------------------------------------------------- results on the graph */

  // Three states this graph can be in, and it says which one it is in every time it is not the
  // first: as captured, a plan under review, or a run's results. A run outranks a plan, because a
  // result is a fact and a plan is a forecast.
  const graphMode = (() => {
    if (runOnThisFlow) {
      // A run whose per-step list could not be read has NO results, so it must not paint the graph.
      // Painting every node "pending" off an unreadable payload would be this modal inventing a
      // result set and then warning, one panel higher, that it has none.
      const usable = graphShowsRun && run && run.readable;
      return usable ? 'run' : 'captured';
    }
    const reviewing = runPanelOpen && plan && planIsForThisConfig && planSkipped.length > 0;
    return reviewing ? 'plan' : 'captured';
  })();

  const graphNodes = useMemo(() => {
    if (graphMode === 'captured') return nodes;

    if (graphMode === 'plan') {
      // Under review the captured statuses stay, because they are what the operator is reading the
      // flow by. Only the steps that will NOT be sent are repainted, since that is the one fact the
      // plan adds to the picture.
      return nodes.map((node) => {
        const skip = planSkippedByCapture[String(node.id)];
        if (!skip) return node;
        return { ...node, run_state: RUN_STATES.skipped };
      });
    }

    return nodes.map((node) => {
      const captureId = String(node.id);
      const result = run && run.byCapture ? run.byCapture[captureId] : null;

      if (!result) {
        // No result reported for this request. While the run is live that is "not yet"; once it is
        // terminal it is "this never ran", which is a different and much louder thing.
        const key = run && run.terminal ? 'never_ran' : 'pending';
        return { ...node, run_state: RUN_STATES[key], size: undefined, duration_ms: undefined };
      }

      const sent = result.state === 'sent';
      return {
        ...node,
        status_code: sent ? result.statusCode : 0,
        run_state: sent && result.statusCode > 0
          ? null
          : RUN_STATES[sent ? 'sent_no_status' : result.state] || { label: result.state, tone: 'off' },
        size: sent && result.sizeBytes > 0 ? result.sizeBytes : undefined,
        duration_ms: result.durationMs > 0 ? result.durationMs : undefined,
      };
    });
  }, [graphMode, nodes, planSkippedByCapture, run]);

  /* ------------------------------------------------------------- edit as flow */

  // The bridge to conditionals. A detected flow has no step rows, so it cannot carry a condition; a
  // built flow can. This is the one click from "I detected this" to "I want to branch on it", and it
  // exists here because nobody discovers that the builder can seed itself from a detected flow by
  // opening the builder and looking at an empty list.
  const editAsFlow = async () => {
    if (!selectedFlowId || !targetId || promoting) return;
    setPromoting(true);
    setPromoteError('');
    setPromoteNotice('');
    try {
      const { ok, status, data, body } = await requestJSON(
        `/api/request-flow-builder/${targetId}/from-flow`,
        {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            flow_id: selectedFlowId,
            include_all: Boolean(showAllResources),
            overrides: overridesPayload,
          }),
        }
      );
      if (!ok || !data || !data.flow) {
        setPromoteError(errorMessage(data, body, status));
        return;
      }
      const built = data.flow;
      if (onEditAsFlow) {
        onEditAsFlow(String(built.id), built);
        setPromoteNotice(`Opened "${built.name}" in the request flow builder.`);
        return;
      }
      setPromoteNotice(
        `Built "${built.name}" with ${countOf(Number(built.step_count || (data.steps || []).length) || 0, 'steps')}. `
        + 'Open the request flow builder to add conditions to it.'
      );
    } catch (err) {
      setPromoteError(`Could not reach the framework: ${err.message}`);
    } finally {
      setPromoting(false);
    }
  };

  /* ------------------------------------------- running a built flow to verify it */

  // The steps the plan says will actually go out. GetRequestFlow already returns this preview on the
  // SAME response the steps came from, so the numbers under the Run button cost no extra request and
  // no dry-run round trip: they are on screen BEFORE the click rather than behind it.
  //
  // Counted from the server's own preview rows and never from the step list, because "enabled" is
  // only half of it - a step can be in scope and armed and still be refused by the deny list or an
  // exclusion rule, and a count that ignored that would under-promise the traffic by exactly the
  // requests an operator most wants to know about.
  const builtPlan = useMemo(() => {
    const rows = (builtDetail && Array.isArray(builtDetail.preview)) ? builtDetail.preview : [];
    const willSend = rows.filter((p) => p && p.enabled !== false && !String(p.refusal || '').trim());
    const hosts = Array.from(new Set(
      willSend.map((p) => String(p.host || '').trim()).filter(Boolean)
    )).sort();
    return {
      total: rows.length,
      willSend: willSend.length,
      skipped: rows.length - willSend.length,
      hosts,
      known: rows.length > 0,
    };
  }, [builtDetail]);

  // POST .../replay. THIS SENDS LIVE REQUESTS to the engagement target.
  //
  // No dry run is fetched first and that is not a gap: the dry run is builtPlan above, already on
  // screen, drawn from the preview the server sent with the steps. The gate this screen keeps is the
  // one that matters - the counts and the hosts are readable before the click, and the click itself
  // is a single, differently-coloured, explicitly-labelled action that says how many requests it
  // will send.
  //
  // Steps that are turned OFF are skipped by the server and never sent. That switch belongs to the
  // builder, and nothing on this screen changes it.
  const replayBuiltFlow = async () => {
    if (!selectedFlowId || !selectedIsBuilt || builtReplaying) return;
    setBuiltReplaying(true);
    setBuiltReplayError('');
    try {
      const { ok, status, data, body } = await requestJSON(builtReplayURL(selectedFlowId), {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        // Deliberately empty: the caps are the server's resolved engagement caps, and this screen
        // does not offer to raise them. A rate limit an operator can quietly widen from a modal
        // whose subject is "prove this flow works" is a rate limit that gets widened by accident.
        body: JSON.stringify({}),
      });
      if (!ok || !data || !data.run) {
        setBuiltReplayError(status === 404
          ? 'This version of the server cannot run built flows. Update the framework and try again. Nothing was sent.'
          : errorMessage(data, body, status));
        return;
      }
      // The map is the run that just happened, straight from the response, so it is on screen
      // without waiting for a second fetch.
      setBuiltRun(data.run);
      setBuiltRunFresh(true);
      setBuiltRunError('');
      // NOT set to "verified" here, however obvious that looks. The state is the server's
      // derivation and this screen must not be a second opinion about it: a step edited while the
      // run was in flight makes the run stale the moment it lands, and an optimistic word written
      // here would outrank the server's and never be corrected. It is cleared, the map says "just
      // ran" in the meantime, and the refetch below supplies the real answer.
      setBuiltRunVerification('');
      // ...and the LIST's badge is refetched rather than assumed, because the verification state is
      // the server's derivation from two timestamps and this screen must not be a second opinion
      // about it. A step edited while the run was in flight comes back stale, correctly.
      runFlowSearch(flowQuery);
    } catch (err) {
      setBuiltReplayError(`Could not reach the framework: ${err.message}`);
    } finally {
      setBuiltReplaying(false);
    }
  };

  /* ------------------------------------------------------------------ render */

  const targetHost = hostLikeOf(activeTarget && activeTarget.scope_target);

  // The counts of a recorded flow by status class, such as "2xx 9".
  const statusCounts = (summary) => Object.entries(summary || {})
    .filter(([, count]) => Number(count) > 0)
    .sort((a, b) => a[0].localeCompare(b[0]))
    .map(([key, count]) => `${key} ${count}`);

  const verificationPill = (state) => (
    <span title={VERIFY_STATES[state].hint}>
      <StatusPill label={VERIFY_STATES[state].label} tone={VERIFY_STATES[state].tone} />
    </span>
  );

  const renderFlowRow = (flow) => {
    const selected = flow.id === selectedFlowId;
    const built = isBuiltFlow(flow);
    const named = Boolean(givenFlowName(flow));
    const source = SOURCES[detectionSourceOf(flow, flowSources)];
    const owningRun = runId && runFlowId === flow.id;
    // The server leaves step_count out for a flow without steps and sends the same number in request_count.
    const count = built ? flow.step_count ?? flow.request_count : flow.request_count;
    const verification = verificationOf(flow);
    const outcome = runOutcomeOf(flow);
    const lastRun = built ? timeOf(flow.last_run_at) : '';
    const facts = [
      flow.host && flow.host !== targetHost && flow.host,
      Number.isFinite(Number(count)) && countOf(Number(count), built ? 'steps' : 'requests'),
      !built && Number(flow.hidden_count) > 0 && `${flow.hidden_count} hidden`,
      !built && formatDuration(flow.duration_ms),
      ...(built ? [] : statusCounts(flow.status_summary)),
      !built && flow.has_redirects && 'Redirects',
      !built && flow.has_body && 'Request body',
    ].filter(Boolean);
    return (
      <button
        key={flow.id}
        type="button"
        aria-current={selected ? 'true' : undefined}
        onClick={() => selectFlow(flow.id)}
        className={`af-rq-item rfl-flow-row${selected ? ' is-active' : ''}`}
        title={[flowTitle(flow), flow.host, flow.description].filter(Boolean).join('\n')}
      >
        <span className="af-rq-line is-tight">
          <span className={`af-rq-clip ${named || built ? 'af-rq-name' : 'af-rq-mono af-rq-strong'}`}>
            {flowTitle(flow)}
          </span>
          {built && (
            <span className="af-tag af-rq-end" title="Steps you made in the request flow builder. They can have conditions.">
              Built
            </span>
          )}
          {source && <span className="af-tag af-rq-end" title={source.hint}>{source.label}</span>}
        </span>
        {(named || built) && flow.label && (
          <span className={`af-rq-clip af-rq-meta${built ? '' : ' af-rq-mono'}`}>{flow.label}</span>
        )}
        <span className="af-rq-line af-rq-meta">
          {facts.map((fact) => <span key={fact}>{fact}</span>)}
        </span>
        <span className="af-rq-line af-rq-meta">
          {timeOf(flow.started_at) && <span>{built ? 'Created ' : ''}{timeOf(flow.started_at)}</span>}
          {lastRun && <span>Last run {lastRun}</span>}
          {!built && flow.root_kind === 'burst' && (
            <span title="No page load started this flow. It was cut out where the traffic paused, so its start and end are a guess.">
              Found by time
            </span>
          )}
        </span>
        {(verification || outcome || owningRun) && (
          <span className="af-rq-line">
            {owningRun && (
              <StatusPill label={runIsLive ? 'Running' : 'Ran in this session'} tone="neutral" spinner={runIsLive} />
            )}
            {verification && verificationPill(verification)}
            {outcome && (
              <span title={outcome.hint}><StatusPill label={outcome.label} tone={outcome.tone} /></span>
            )}
          </span>
        )}
      </button>
    );
  };

  const renderEditor = () => (
    <>
      <div className="af-rq-line">
        <h4 className="af-rq-title">Raw request</h4>
        {editorLoading && <Spin size={14} />}
        <span className="af-rq-end af-rq-meta">{countOf(byteLength(draft), 'bytes')}</span>
      </div>

      {versions.length > 0 && (
        <FormField label="Version" hint="A run of this flow sends this version of the request.">
          {(field) => (
            <select
              {...field}
              value={selectedVersionId}
              onChange={(e) => pickVersion(e.target.value)}
              className="af-rq-field w-100"
            >
              {versions.map((v) => (
                <option key={v.id} value={v.id}>
                  {v.is_original ? 'Original, as recorded' : v.label || 'Edited'}
                  {v.summary ? `: ${v.summary}` : ''}
                </option>
              ))}
            </select>
          )}
        </FormField>
      )}

      {editorError && <Callout tone="danger" compact>{editorError}</Callout>}
      {versionsNote && <Callout tone="warning" compact>{versionsNote}</Callout>}

      <textarea
        value={draft}
        onChange={(e) => {
          const typedText = e.target.value;
          setDraft((prev) => applyTextEdit(prev, typedText, prev.includes('\r\n') ? '\r\n' : '\n'));
          setSaveNotice('');
          setSaveError('');
        }}
        aria-label="Raw HTTP request. Every byte is editable."
        spellCheck={false}
        disabled={editorLoading}
        rows={14}
        wrap="off"
        className="af-rq-field is-mono"
      />

      <FormField label="Base URL" hint="Used when the first line of the request has only a path.">
        {(field) => (
          <input
            {...field}
            value={baseUrl}
            onChange={(e) => { setBaseUrl(e.target.value); setSaveNotice(''); setSaveError(''); }}
            placeholder="https://host"
            spellCheck={false}
            disabled={editorLoading}
            className="af-rq-field is-mono w-100"
          />
        )}
      </FormField>

      {saveError && <Callout tone="danger" compact>{saveError}</Callout>}
      {saveNotice && <Callout tone="success" compact>{saveNotice}</Callout>}
      {/* Only once there is a version to be different from. Without that guard this shows for a
          request without versions, where nobody typed anything. */}
      {dirty && selectedVersion && (
        <Callout tone="warning" compact>Your edits are not saved yet. A run sends saved versions only.</Callout>
      )}

      <div className="af-rq-line">
        <Button
          size="sm"
          busy={saving}
          busyLabel="Saving"
          disabled={!versionsAvailable || !dirty || editorLoading}
          onClick={saveVersion}
          title={!versionsAvailable
            ? 'This version of the server cannot save edits here.'
            : (dirty ? 'The versions you saved before stay as they are.' : 'Nothing changed since this version.')}
        >
          Save as new version
        </Button>
        <Button size="sm" tier="ghost" disabled={!dirty || saving || !selectedVersion} onClick={revertDraft}>
          Discard edits
        </Button>
      </div>
    </>
  );

  // What the last dry run and the last run say about the selected request.
  const renderNodeRunState = () => {
    const captureId = String(selectedNode.id);
    const send = sendPlanByCapture[captureId];
    const result = run && run.byCapture ? run.byCapture[captureId] : null;
    const skip = planSkippedByCapture[captureId];
    return (
      <>
        {send && send.edited && (
          <Fact label="A run sends">
            {send.version && send.version.label ? `Your edit "${send.version.label}"` : 'Your edited version'}
          </Fact>
        )}
        {skip && (
          <Fact label="Dry run">Skipped: {skip.skipDetail || wordsOf(skip.skipReason) || 'the server did not say why'}</Fact>
        )}
        {result && (
          <Fact label="Last run">
            {result.state === 'sent' && result.statusCode > 0
              ? <HttpStatusCode code={result.statusCode} />
              : (RUN_STATES[result.state] || { label: result.state }).label}
            {result.durationMs > 0 && ` in ${formatDuration(result.durationMs)}`}
            {result.reason && <div className="af-rq-meta">{result.reason}</div>}
            {result.error && <div className="af-rq-error">{result.error}</div>}
          </Fact>
        )}
      </>
    );
  };

  // One pair of boxes for both kinds of flow. Clear removes the name of a detected flow. A built flow
  // has none to go back to, and DELETE on its route would delete the flow itself.
  const renderNaming = ({ placeholder, allowClear, hint }) => (
    <>
      <FormField label="Name" hint={hint} error={namingError || null}>
        {(field) => (
          <input
            {...field}
            type="text"
            className="af-rq-field w-100"
            placeholder={placeholder}
            maxLength={200}
            value={nameDraft}
            onChange={(e) => setNameDraft(e.target.value)}
            disabled={namingSaving}
          />
        )}
      </FormField>
      <FormField label="Description">
        {(field) => (
          <textarea
            {...field}
            className="af-rq-field"
            rows={2}
            placeholder="What this flow does"
            value={descDraft}
            onChange={(e) => setDescDraft(e.target.value)}
            disabled={namingSaving}
          />
        )}
      </FormField>
      <div className="af-rq-line">
        <Button
          size="sm"
          busy={namingSaving}
          busyLabel="Saving"
          disabled={!namingDirty || !nameDraft.trim()}
          onClick={saveFlowName}
          title={nameDraft.trim() ? undefined : 'A flow needs a name before it can have a description.'}
        >
          Save
        </Button>
        {allowClear && (savedName || savedDesc) && (
          <Button
            size="sm"
            tier="ghost"
            onClick={clearFlowName}
            disabled={namingSaving}
            title="Remove the name and the description. The flow is then called by its first request again."
          >
            Clear
          </Button>
        )}
        {namingDirty && !namingSaving && <span className="af-rq-meta">Not saved</span>}
      </div>
    </>
  );

  // THE MAP OF A BUILT FLOW IS THE TRACE OF ITS LAST RUN.
  //
  //   unverified  it never ran, so there is no map. The screen says so and offers the run.
  //   stale       there is a map, and a step was edited since. It is drawn and marked.
  //   verified    the newest run is newer than the newest step edit.
  //
  // The word is the server's and never worked out here. The list and the runs route both send it, at
  // different moments, so the run ids are compared: a word about run N must not stand over run N+1.
  // Right after a run neither of them describes it yet. Then the state is pending and not guessed.
  const shownRunId = String((builtRun && builtRun.run_id) || '');
  const rowRunId = String((selectedFlowRow && selectedFlowRow.last_run_id) || '');
  const rowDescribesShownRun = Boolean(shownRunId) && rowRunId === shownRunId;
  const builtVerification = builtRun
    ? (rowDescribesShownRun ? selectedRowVerification : (builtRunFresh ? '' : builtRunVerification))
    : (selectedRowVerification || builtRunVerification || '');
  // Waiting for the server's word about a run that just happened, as opposed to a build that does
  // not report one at all. Different sentences, because one resolves in a moment and one never will.
  const verificationPending = Boolean(builtRun) && !builtVerification && builtRunFresh;
  const builtRunAt = builtRun
    ? timeOf(builtRun.started_at)
    : timeOf(selectedFlowRow && selectedFlowRow.last_run_at);

  const renderRunFlowButton = (label) => (
    <Button
      size="sm"
      tier="primary"
      icon="bi-play-fill"
      busy={builtReplaying}
      busyLabel="Running"
      disabled={builtLoading || !selectedFlowId}
      onClick={replayBuiltFlow}
      title={builtPlan.known
        ? `Sends ${countOf(builtPlan.willSend, 'requests')} to the target.`
        : 'Sends the steps of this flow to the target.'}
    >
      {label}
    </Button>
  );

  // What the run button is about to send, before it is pressed. These counts come from the preview
  // that arrived with the steps, so they cost no request.
  const renderRunPlanLine = () => builtPlan.known && (
    <p className="af-rq-meta">
      {builtPlan.willSend} of {countOf(builtPlan.total, 'steps')} would be sent
      {builtPlan.hosts.length > 0 && ` to ${builtPlan.hosts.join(', ')}`}.
      {builtPlan.skipped > 0 && ` ${builtPlan.skipped} skipped: turned off, out of scope or refused by a rule.`}
    </p>
  );

  const renderBuiltFlowMap = () => {
    const steps = (builtDetail && Array.isArray(builtDetail.steps)) ? builtDetail.steps : [];
    if (builtRunLoading && !builtRun) return <LoadingState message="Loading the last run" />;

    const errors = (
      <>
        {builtReplayError && <Callout tone="danger" compact className="m-3">{builtReplayError}</Callout>}
        {builtRunError && <Callout tone="warning" compact className="m-3">{builtRunError}</Callout>}
      </>
    );

    if (!builtRun) {
      // It never ran, or the run is there and could not be read. Two answers, never one blank panel.
      const claimsRun = builtVerification === VERIFY_STALE || builtVerification === VERIFY_VERIFIED;
      return (
        <>
          {errors}
          <EmptyState
            icon="bi-diagram-2"
            title={claimsRun ? 'The last run could not be read' : 'This flow has never been run'}
            body={claimsRun
              ? `${builtRunAt ? `It ran on ${builtRunAt}. ` : ''}Run the flow again to draw a new map.`
              : 'There is no map because nothing has been sent yet. A run records every step in order, the condition that matched and where it stopped.'}
            action={(
              <div className="d-flex flex-column align-items-center gap-2">
                {renderRunFlowButton(claimsRun ? 'Run it again' : 'Run this flow')}
                {renderRunPlanLine()}
                <p className="af-rq-meta">This sends real requests to the target.</p>
              </div>
            )}
            className="py-5 px-4"
          />
        </>
      );
    }

    const outcome = RUN_OUTCOMES[String(builtRun.outcome || '').trim().toLowerCase()];
    return (
      <>
        {errors}
        <div className="af-rq-note af-rq-line">
          {builtVerification && verificationPill(builtVerification)}
          {builtRunFresh && <StatusPill label="Ran just now" tone="neutral" />}
          {outcome && <span title={outcome.hint}><StatusPill label={outcome.label} tone={outcome.tone} /></span>}
          {verificationPending && <span className="af-rq-meta">Checking whether this map is up to date</span>}
          {!builtVerification && !verificationPending && (
            <span className="af-rq-meta">This version of the server does not say whether the map is up to date.</span>
          )}
          {renderRunPlanLine()}
        </div>
        <BuiltFlowRunMap
          key={`${selectedFlowId}-${builtRun.run_id || 'run'}`}
          run={builtRun}
          steps={steps}
          stale={builtVerification === VERIFY_STALE}
          selectedStepId={selectedStepId}
          onSelect={(id) => setSelectedStepId((prev) => {
            const next = id === null || id === undefined ? null : String(id);
            // Clicking the selected step clears the selection, because there is no other way to do it.
            return prev && next && prev === next ? null : next;
          })}
        />
      </>
    );
  };

  // A built flow has no recorded requests. It has steps, and they come from the builder's own route.
  const renderBuiltDetails = () => {
    const flow = builtFlow;
    const steps = (builtDetail && Array.isArray(builtDetail.steps)) ? builtDetail.steps : [];
    const previewById = {};
    ((builtDetail && Array.isArray(builtDetail.preview)) ? builtDetail.preview : []).forEach((p) => {
      if (p && p.step_id) previewById[String(p.step_id)] = p;
    });
    const row = selectedFlowRow || {};
    const enabled = flow ? Number(flow.enabled_count) : NaN;
    const count = flow && Number.isFinite(Number(flow.step_count)) ? Number(flow.step_count) : steps.length;
    return (
      <>
        <section className="af-rq-section">
          {builtLoading && <LoadingState message="Loading the steps" className="py-2" />}
          {builtDetailError && <Callout tone="danger" compact>{builtDetailError}</Callout>}
          {flow && renderNaming({ placeholder: 'Name this flow', allowClear: false })}
          <dl className="af-facts af-rq-facts">
            <Fact label="Origin">{row.label || (flow && flow.source) || 'Unknown'}</Fact>
            <Fact label="Base URL" mono>{(flow && flow.base_url) || row.host || 'Unknown'}</Fact>
            <Fact label="Steps">
              {count}{Number.isFinite(enabled) && enabled !== count ? `, ${enabled} turned on` : ''}
            </Fact>
            <Fact label="Created">{timeOf((flow && flow.created_at) || row.started_at) || 'Unknown'}</Fact>
            {/* The time of the flow itself. Editing a step does not change it, so it is not what
                "Out of date" compares. */}
            <Fact label="Last changed">{timeOf((flow && flow.updated_at) || row.ended_at) || 'Unknown'}</Fact>
            {builtVerification && (
              <Fact label="Map">
                {verificationPill(builtVerification)}
                {builtRunAt && <div className="af-rq-meta">Last run {builtRunAt}</div>}
              </Fact>
            )}
            {builtDetail && builtDetail.scope_boundary && (
              <Fact label="Scope">{String(builtDetail.scope_boundary)}</Fact>
            )}
          </dl>
        </section>

        <section>
          <h4 className="af-rq-group">Steps</h4>
          {steps.length === 0 && !builtLoading && (
            <p className="af-rq-pad af-rq-text">This flow has no steps.</p>
          )}
          {steps.slice().sort((a, b) => Number(a.step_order) - Number(b.step_order)).map((step) => {
            const pv = previewById[String(step.id)] || {};
            const line = requestLineOf(step.raw_request);
            const verb = pv.method || line.method;
            const picked = Boolean(selectedStepId) && String(selectedStepId) === String(step.id);
            // How often the shown run reached this step. Null means that no run is shown, which is
            // not the same as "not reached".
            const ranTimes = builtRun && Array.isArray(builtRun.trace)
              ? builtRun.trace.filter((e) => e && String(e.step_id) === String(step.id)).length
              : null;
            // Most steps are named after their request, and then the request is not written twice.
            const request = `${verb} ${line.path || pv.target || ''}`.trim();
            const facts = [
              Number(pv.conditions) > 0 && countOf(Number(pv.conditions), 'conditions'),
              ranTimes === 0 && 'Not reached in this run',
              ranTimes > 1 && `Reached ${ranTimes} times in this run`,
            ].filter(Boolean);
            return (
              <div key={step.id} className={`af-rq-item is-static${picked ? ' is-active' : ''}`}>
                <span className="af-rq-line is-tight">
                  <span className="af-rq-meta">{step.step_order}</span>
                  <span className="af-rq-name af-rq-clip">{step.name || 'Step without a name'}</span>
                  <span className="af-rq-end af-rq-line is-tight">
                    {step.enabled === false && <span className="af-tag" title="Turned off, so a run skips it.">Off</span>}
                    {pv.in_scope === false && (
                      <span title="A run does not send this step."><StatusPill label="Out of scope" tone="warning" /></span>
                    )}
                  </span>
                </span>
                {request !== step.name && <span className="af-rq-meta af-rq-mono af-rq-clip">{request}</span>}
                {facts.length > 0 && (
                  <span className="af-rq-line af-rq-meta">{facts.map((fact) => <span key={fact}>{fact}</span>)}</span>
                )}
              </div>
            );
          })}
          {builtDetail && builtDetail.branch_note && (
            <p className="af-rq-pad af-rq-text">{builtDetail.branch_note}</p>
          )}
        </section>
      </>
    );
  };

  const renderRequestDetails = () => (
    <section className="af-rq-section" key="request">
      <h4 className="af-rq-title">Selected request</h4>
      <dl className="af-facts af-rq-facts">
        <Fact label="Request" mono>{selectedNode.method || '?'} {selectedNode.url || selectedNode.path || ''}</Fact>
        <Fact label="Status">
          {selectedNode.status_code ? <HttpStatusCode code={selectedNode.status_code} /> : 'No response recorded'}
        </Fact>
        <Fact label="Sent">{timeOf(selectedNode.timestamp) || 'Unknown'}</Fact>
        <Fact label="Duration">{formatDuration(selectedNode.duration_ms) || 'Not recorded'}</Fact>
        {/* The size of what was stored. A response body that was not stored counts as 0 here. */}
        <Fact label="Stored body">{formatBytes(selectedNode.size) || '0 B'}</Fact>
        <Fact label="Type">
          {[selectedNode.resource_type, selectedNode.mime_type].filter(Boolean).join(', ') || 'Unknown'}
        </Fact>
        <Fact label="Initiator">{selectedNode.initiator || 'Not recorded'}</Fact>
        <Fact label="Request body">{selectedNode.has_body ? 'Yes' : 'No'}</Fact>
        {renderNodeRunState()}
      </dl>
      <div>
        <Button
          size="sm"
          icon="bi-arrow-repeat"
          disabled={!onOpenInRepeater}
          onClick={() => onOpenInRepeater && onOpenInRepeater(String(selectedNode.id))}
        >
          Open in Replay requests
        </Button>
      </div>
      {renderEditor()}
    </section>
  );

  const renderDetails = () => {
    if (selectedIsBuilt) return renderBuiltDetails();
    if (!flowSummary) return <p className="af-rq-pad af-rq-text">Pick a flow on the left to see its details.</p>;
    const source = SOURCES[selectedFlowSource];
    const flowSection = (
      <section className="af-rq-section" key="flow">
        <h4 className="af-rq-title">Flow</h4>
        {renderNaming({
          placeholder: flowSummary.label || 'Name this flow',
          allowClear: true,
          hint: savedName ? null : 'Without a name, the flow is called by its first request.',
        })}
        <dl className="af-facts af-rq-facts">
          <Fact label="First request" mono>{flowSummary.label}</Fact>
          <Fact label="Host">{flowSummary.host || 'Unknown'}</Fact>
          <Fact label="Started">{timeOf(flowSummary.started_at) || 'Unknown'}</Fact>
          <Fact label="Duration">{formatDuration(flowSummary.duration_ms) || 'Not recorded'}</Fact>
          <Fact label="Requests">
            {flowSummary.request_count}
            {Number(flowSummary.hidden_count) > 0 && `, ${flowSummary.hidden_count} hidden as page resources`}
          </Fact>
          <Fact label="Statuses">{statusCounts(flowSummary.status_summary).join(', ') || 'None recorded'}</Fact>
          {source && <Fact label="Found by"><span title={source.hint}>{source.label}</span></Fact>}
          {flowSummary.root_kind === 'burst' && (
            <Fact label="Start and end">A guess from pauses in the traffic, because no page load started this flow.</Fact>
          )}
          {editedCount > 0 && (
            <Fact label="Your edits">{editedCount} of {countOf(nodes.length, 'requests')}</Fact>
          )}
        </dl>
        {!selectedNode && (
          <p className="af-rq-text">Pick a request on the map to read it, edit it or open it in Replay requests.</p>
        )}
      </section>
    );
    return selectedNode ? [renderRequestDetails(), flowSection] : flowSection;
  };

  // The dry run, request by request.
  const renderPlanSteps = () => {
    if (!planSteps.length) {
      return <p className="af-rq-text">The server did not list the requests of this dry run.</p>;
    }
    const rows = planShowAllSteps ? planSteps : planSteps.slice(0, 12);
    return (
      <div className="af-rq-plan">
        {rows.map((step) => {
          const send = sendPlanByCapture[step.captureId];
          const node = send && send.node;
          const url = step.url || (node && (node.url || node.path)) || '';
          return (
            <div key={step.key} className="af-rq-line is-tight">
              <span className="af-rq-meta">{step.index}</span>
              <span className="af-rq-method">{step.method || (node && node.method) || '?'}</span>
              <span className="af-rq-mono af-rq-clip" title={url}>{url}</span>
              <span className="af-rq-end af-rq-line is-tight">
                {send && send.edited && (
                  <span className="af-tag" title={`Sends "${(send.version && send.version.label) || 'your edited version'}".`}>
                    Edited
                  </span>
                )}
                {!step.willSend && (
                  <span className="af-rq-meta" title={step.skipDetail || undefined}>
                    Skipped{step.skipReason ? `: ${wordsOf(step.skipReason)}` : ''}
                  </span>
                )}
              </span>
            </div>
          );
        })}
        {planSteps.length > rows.length && (
          <Button size="sm" tier="link" onClick={() => setPlanShowAllSteps(true)}>
            Show all {planSteps.length.toLocaleString()}
          </Button>
        )}
      </div>
    );
  };

  const renderRunProgress = () => {
    if (!runOnThisFlow || !run) return null;
    const sent = Number.isFinite(run.sentTotal) ? run.sentTotal : run.counts.sent;
    const planned = Number.isFinite(run.plannedTotal) && run.plannedTotal > 0
      ? run.plannedTotal
      : (plannedCount || run.steps.length || nodes.length);
    const percent = planned > 0 ? Math.min(100, Math.round((sent / planned) * 100)) : 0;
    const elapsed = elapsedText(run.startedAt, run.completedAt, runStartedAtRef.current);
    const status = wordsOf(run.status) || 'unknown';
    return (
      <>
        <div className="af-rq-line">
          <StatusPill
            label={status.charAt(0).toUpperCase() + status.slice(1)}
            tone={run.terminal && (run.stopReason || run.counts.failed > 0) ? 'warning' : 'neutral'}
            spinner={runIsLive}
          />
          <span className="af-rq-meta">
            {[
              `${sent.toLocaleString()} of ${countOf(planned, 'requests')} sent`,
              run.counts.skipped > 0 && `${run.counts.skipped.toLocaleString()} skipped`,
              run.counts.failed > 0 && `${run.counts.failed.toLocaleString()} failed`,
              elapsed,
            ].filter(Boolean).join(', ')}
          </span>
          {runIsLive && (
            <Button
              size="sm"
              className="af-rq-end"
              busy={cancelling}
              busyLabel="Cancelling"
              onClick={cancelRun}
              title="The requests that were already sent stay on the map. Nothing more is sent."
            >
              Cancel run
            </Button>
          )}
        </div>
        {runIsLive && (
          <div
            className="af-progress-track"
            role="progressbar"
            aria-label="Requests sent"
            aria-valuenow={percent}
            aria-valuemin={0}
            aria-valuemax={100}
          >
            <div className="af-progress-fill" style={{ width: `${percent}%` }} />
          </div>
        )}
        {cancelNotice && <p className="af-rq-text">{cancelNotice}</p>}
        {run.stopReason && <Callout tone="danger" compact title="Stopped early.">{run.stopReason}</Callout>}
        {run.terminal && !run.stopReason && unexplainedStop > 0 && (
          <Callout tone="warning" compact>
            {countOf(unexplainedStop, 'requests')} {unexplainedStop === 1 ? 'was' : 'were'} never sent, and the
            server gave no reason. Do not count {unexplainedStop === 1 ? 'it' : 'them'} as passed.
          </Callout>
        )}
        {run.unrecognisedStatus && (
          <Callout tone="warning" compact>
            This window does not know the status &quot;{run.status}&quot;, so it treats the run as still running.
            Close the run when its numbers stop changing.
          </Callout>
        )}
        {run.repeats > 0 && (
          <p className="af-rq-text">
            {countOf(run.repeats, 'requests')} {run.repeats === 1 ? 'was' : 'were'} sent more than once. The map
            shows the last result.
          </p>
        )}
        {!run.readable && (
          <Callout tone="warning" compact>
            The server sent no result per request, so the map still shows the recorded statuses.
          </Callout>
        )}
        {run.lastError && <p className="af-rq-warn">Last error: {run.lastError}</p>}
        {runPollError && <Callout tone="danger" compact>{runPollError}</Callout>}
        {run.terminal && (
          <p className="af-rq-meta">
            Finished{timeOf(run.completedAt) ? ` ${timeOf(run.completedAt)}` : ''}. The results stay on the map
            until you close this run.
          </p>
        )}
      </>
    );
  };

  const closeRunPanel = () => {
    if (runOnThisFlow) {
      setRunId('');
      setRunFlowId('');
      setRunFlowLabel('');
      setRun(null);
      setRunPollError('');
      setCancelNotice('');
      runStartedAtRef.current = 0;
    }
    setRunPanelOpen(false);
  };

  const renderRunPanel = () => {
    if (!runPanelOpen && !runOnThisFlow) return null;
    // Only this panel shows the progress and why a run stopped, so it stays open while one is going.
    const locked = runOnThisFlow && runIsLive && !(run && run.unrecognisedStatus);
    const warning = String(firstOf(plan, ['warning', 'note']) || '');
    const planFacts = plan ? [
      planSkipped.length > 0 && `${planSkipped.length.toLocaleString()} skipped`,
      editedCount > 0 && `${editedCount.toLocaleString()} with your edits`,
      planCaps.rps !== null && `${planCaps.rps} per second`,
      planCaps.seconds !== null && `about ${formatDuration(planCaps.seconds * 1000)}`,
      planCaps.maxSteps !== null && `at most ${countOf(planCaps.maxSteps, 'requests')}${
        { engagement: ' (the limit of this program)', ceiling: ' (the highest limit)' }[planCaps.budgetSource] || ''}`,
    ].filter(Boolean) : [];
    return (
      <section className="af-rq-section is-side">
        <div className="af-rq-line is-tight">
          <h4 className="af-rq-title">Run this flow</h4>
          <Button
            tier="icon"
            size="sm"
            icon="bi-x-lg"
            className="af-rq-end"
            aria-label={runOnThisFlow ? 'Close this run' : 'Close the run panel'}
            title={locked ? 'This panel stays open until the run is finished.' : undefined}
            disabled={locked}
            onClick={closeRunPanel}
          />
        </div>

        {startError && <Callout tone="danger" compact>{startError}</Callout>}
        {planError && <Callout tone="danger" compact>{planError}</Callout>}

        {!runOnThisFlow && (
          <>
            <p className="af-rq-text">
              The requests are sent in the order they were recorded. To react to a response, use
              &quot;Edit as flow&quot;.
            </p>
            {plan && !planIsForThisConfig && (
              <Callout tone="warning" compact>
                Something changed since this dry run. Run it again to see what would be sent now.
              </Callout>
            )}
            {plan && (
              <p className="af-rq-text">
                <span className="af-rq-strong">
                  {plannedCount === null ? 'An unknown number of requests' : countOf(plannedCount, 'requests')} would be sent
                </span>
                {planFacts.map((fact) => `, ${fact}`).join('')}.
              </p>
            )}
            {plan && flowVersionsError && (
              <Callout tone="danger" compact>
                {flowVersionsError}. A run would send every request as it was recorded, without your edits.
              </Callout>
            )}
            {plan && warning && <Callout tone="warning" compact>{warning}</Callout>}
            {plan && renderPlanSteps()}
          </>
        )}

        {renderRunProgress()}

        {!(runOnThisFlow && runIsLive) && (
          <div className="af-rq-line">
            <Button
              tier="primary"
              size="sm"
              icon="bi-play-fill"
              busy={starting}
              busyLabel="Starting"
              disabled={!canSend}
              onClick={startRun}
            >
              {canSend && planIsForThisConfig && plannedCount !== null
                ? `Send ${countOf(plannedCount, 'requests')} now`
                : 'Send now'}
            </Button>
            <Button
              size="sm"
              busy={planning}
              busyLabel="Dry run"
              disabled={!selectedFlowId || runIsLive}
              onClick={runDryRun}
              title="Shows what would be sent. Sends nothing."
            >
              Dry run again
            </Button>
            {gateReason && <span className="af-rq-meta">{gateReason}</span>}
          </div>
        )}
      </section>
    );
  };

  // Says which statuses the map shows whenever they are not simply the recorded ones.
  const renderMapNote = () => {
    if (graphMode === 'plan') {
      return (
        <p className="af-rq-note af-rq-text">
          {countOf(planSkipped.length, 'requests')} {planSkipped.length === 1 ? 'is' : 'are'} marked as skipped,
          because a run would not send {planSkipped.length === 1 ? 'it' : 'them'}. The other statuses are the
          recorded ones.
        </p>
      );
    }
    if (!runOnThisFlow || !run || !run.readable) return null;
    const showsRun = graphMode === 'run';
    return (
      <div className="af-rq-note af-rq-line">
        <span className="af-rq-text">
          {showsRun
            ? 'The map shows the results of this run.'
            : 'The map shows the recorded statuses, not the ones of this run.'}
          {showsRun && editedCount > 0 && ` ${countOf(editedCount, 'requests')} went out with your edits.`}
        </span>
        <Button size="sm" tier="link" onClick={() => setGraphShowsRun(!showsRun)}>
          {showsRun ? 'Show the recorded statuses' : 'Show the results of this run'}
        </Button>
      </div>
    );
  };

  const renderListNotes = () => {
    const { reported, unverified, stale, verified } = builtVerificationTally;
    const tally = [
      verified > 0 && `${verified} of ${reported} built flows up to date`,
      unverified > 0 && `${unverified} never run`,
      stale > 0 && `${stale} out of date`,
    ].filter(Boolean).join(', ');
    return (
      <>
        {flowsTruncated && (
          <p className="af-rq-note af-rq-warn">
            More than {FLOW_LIMIT.toLocaleString()} flows match. Narrow the query to see the rest.
          </p>
        )}
        {flowsBuiltCount > 0 && flowQuery.trim() !== '' && (
          <p className="af-rq-note af-rq-meta">
            {flowsBuiltNote || 'Built flows are listed first. The query does not filter them.'}
          </p>
        )}
        {reported > 1 && verified < reported && (
          <p className="af-rq-note af-rq-meta">
            {verified === 0 && `None of the ${reported} built flows is up to date: `}{tally}.
          </p>
        )}
      </>
    );
  };

  const renderMapHead = () => {
    if (!selectedFlowId) return <div className="af-rq-head"><h3 className="af-rq-title">Map</h3></div>;
    return (
      <div className="af-rq-head">
        <h3 className="af-rq-title af-rq-clip">{flowTitle(selectedFlowRow || flowSummary)}</h3>
        {selectedIsBuilt && <span className="af-tag">Built</span>}
        {!selectedIsBuilt && editedCount > 0 && (
          <span className="af-tag" title="A run sends your edited version of these requests.">
            {editedCount} of {nodes.length} edited
          </span>
        )}
        {loadingDetail && <Spin size={14} />}
        <span className="af-rq-end af-rq-line is-tight">
          {selectedIsBuilt ? (
            <>
              <Button
                size="sm"
                disabled={!onEditAsFlow}
                onClick={() => onEditAsFlow && onEditAsFlow(String(selectedFlowId))}
              >
                Open in builder
              </Button>
              {/* Without a run the empty map below has the button, with what it would send. */}
              {builtRun && renderRunFlowButton('Run flow')}
            </>
          ) : (
            <>
              <Button
                size="sm"
                busy={promoting}
                busyLabel="Copying"
                onClick={editAsFlow}
                title="Copies this flow into the request flow builder, where its steps can have conditions."
              >
                Edit as flow
              </Button>
              <Button
                size="sm"
                tier={runPanelOpen || runOnThisFlow ? 'secondary' : 'primary'}
                icon="bi-play-fill"
                onClick={openRunPanel}
                title="Shows what would be sent first. Sends nothing yet."
              >
                Run flow
              </Button>
            </>
          )}
        </span>
      </div>
    );
  };

  const renderMap = () => {
    if (!selectedFlowId) {
      return (
        <EmptyState
          icon="bi-diagram-2"
          title="Pick a flow"
          body="A flow is one page load and everything that came with it, such as a login with its redirects."
          className="py-5 px-4"
        />
      );
    }
    if (selectedIsBuilt) return renderBuiltFlowMap();
    if (!flowDetail) return loadingDetail ? <LoadingState message="Loading the flow" /> : null;
    return (
      // Keyed on the flow, so "Draw all" of one large flow does not stay on for the next one.
      <RequestFlowChart
        key={selectedFlowId}
        nodes={graphNodes}
        edges={edges}
        selectedId={selectedNodeId}
        onSelect={async (id) => {
          const next = id === null || id === undefined ? null : String(id);
          if (next === selectedNodeId || await mayReplaceTyped(requestTyped)) setSelectedNodeId(next);
        }}
        hiddenCount={flowDetail.hidden_count}
        showAll={Boolean(flowDetail.show_all)}
        onToggleShowAll={() => setShowAllResources((prev) => !prev)}
        redirectsPromised={Boolean(flowDetail.flow && flowDetail.flow.has_redirects)}
      />
    );
  };

  const renderBody = () => {
    if (!targetId) {
      return (
        <EmptyState
          title="No target selected"
          body="Pick a scope target first. Its flows are then listed here."
          className="py-5"
        />
      );
    }
    const runElsewhere = Boolean(runId) && runFlowId !== selectedFlowId;
    const searched = flowQuery.trim() !== '';
    return (
      <div className="af-rq">
        <div className="af-rq-top">
          <FilterBar
            preset="query"
            placeholder="method = POST AND status >= 400"
            queryLanguage={{
              value: flowQuery,
              onChange: setFlowQuery,
              error: flowsError,
              presets: [],
              helpExtra: (
                <p className="af-rq-text">
                  The query looks at requests. A flow is listed when one of its requests matches. A request that
                  loads or changes something on its own is not a flow: look for it in Replay requests.
                </p>
              ),
            }}
            extraActions={flowsSearching && <Spin size={14} />}
          />
        </div>
        <div className="af-rq-panes af-rq-panes--flows">
          <section className="af-rq-pane is-side" aria-label="Flows">
            <div className="af-rq-head">
              <h3 className="af-rq-title">Flows</h3>
              <span className="af-rq-meta">
                {flows.length.toLocaleString()}
                {flows.length < flowsTotal && ` of ${flowsTotal.toLocaleString()}`}
                {flowsBuiltCount > 0 && ` (${flowsBuiltCount.toLocaleString()} built, ${
                  Math.max(flows.length - flowsBuiltCount, 0).toLocaleString()} detected)`}
              </span>
            </div>
            {renderListNotes()}
            <div className="af-rq-scroll">
              {flows.map(renderFlowRow)}
              {flows.length === 0 && (flowsSearching || !flowsLoaded) && !flowsError && (
                <LoadingState message="Loading flows" />
              )}
              {flows.length === 0 && flowsLoaded && !flowsSearching && (
                <EmptyState
                  icon="bi-diagram-2"
                  title={searched ? 'No flow matches this query' : 'No flows yet'}
                  body={searched ? '' : 'Flows are read from recorded requests. Do a manual crawl or run Detect flows first.'}
                  className="p-4"
                />
              )}
            </div>
          </section>

          <section className="af-rq-pane" aria-label="Map">
            {renderMapHead()}
            <div className="af-rq-scroll">
              {promoteError && <Callout tone="danger" compact className="m-3">{promoteError}</Callout>}
              {promoteNotice && <Callout tone="success" compact className="m-3">{promoteNotice}</Callout>}
              {runElsewhere && runIsLive && (
                <p className="af-rq-note af-rq-text">
                  Another flow is still running{runFlowLabel ? `: ${runFlowLabel}` : ''}. Open it to watch the run.
                </p>
              )}
              {renderRunPanel()}
              {renderMapNote()}
              {flowDetailError && <Callout tone="danger" compact className="m-3">{flowDetailError}</Callout>}
              {renderMap()}
            </div>
          </section>

          <section className="af-rq-pane is-side" aria-label="Details">
            <div className="af-rq-head"><h3 className="af-rq-title">Details</h3></div>
            <div className="af-rq-scroll">{renderDetails()}</div>
          </section>
        </div>
      </div>
    );
  };

  return (
    <AppModal
      show={show}
      onHide={handleClose}
      size="full"
      surface="workspace"
      bodyFlush
      title="Request flows"
      dirty={typed}
      lead={activeTarget?.scope_target || ''}
    >
      {renderBody()}
    </AppModal>
  );
};

export default RequestFlowsModal;
