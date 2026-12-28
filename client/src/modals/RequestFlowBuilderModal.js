import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  AppModal, Button, Callout, EmptyState, FilterBar, FormField, HttpStatusCode, InlineConfirm, LoadingState,
  SegmentedControl, Spin, StatusPill, Tabs, confirmDialog,
} from '../components/ui';
import BuiltFlowRunMap from '../components/BuiltFlowRunMap';
import RequestOptions from '../components/RequestOptions';
import { countOf, formatAbsoluteTime } from '../utils/formatters';
import { flowKindOf, flowTitle, givenFlowName } from '../utils/flowNames';
import { applyTextEdit } from '../utils/rawRequestText';

// Request Flow Builder: the operator assembles a flow by hand.
//
// The passive detector reconstructs what the browser DID. The repeater replays one request. Neither
// lets an operator say "these four requests, in this order, with the token step two captured carried
// into step three, and I want to change the third one". That is what this screen is for, and it is
// the shape almost every access-control and business-logic test actually takes.
//
// Four panes, left to right, in the order the work happens: the flows of this target, the steps of the
// selected flow, the request of the selected step with its values and conditions, and what came back.
//
// Four things this file exists to protect:
//
//   1. AN UNRESOLVED {{af:NAME}} IS NEVER A SURPRISE. A flow whose whole point is carrying a token
//      from step two into step three fails silently when step two's capture never fires and step
//      three sends the literal placeholder. The server refuses that send rather than making it, but
//      the operator still has to be told BEFORE they hit replay, on the step, naming the step that
//      was supposed to produce the value. buildVariableModel is that analysis and it runs over the
//      LIVE editor buffer, so the warning appears while the placeholder is still being typed.
//
//   2. WHAT IS IN THE EDITOR IS WHAT GETS SAVED. Nothing here reformats, re-orders headers or trims
//      whitespace. The one exception is the line terminator, because a browser textarea normalises
//      every terminator in its value to a bare LF; applyTextEdit keeps the ones that were not
//      touched. Same rule, and the same reason, as the repeater.
//
//   3. UNSAVED BYTES ARE NOT THROWN AWAY BY A CLICK. Selecting another step, another flow, or
//      closing the modal with an edited buffer asks first.
//
//   4. A FLOW THAT CAN LOOP SAYS SO BEFORE IT RUNS, AND A RUN THAT LOOPED SAYS WHY IT STOPPED.
//      Conditions turn a straight line into a decision tree, and a goto that points backwards is a
//      loop. A loop against a live programme is a denial of service, which is out of scope on every
//      programme this framework is pointed at. So: the graph is walked at AUTHORING time and a cycle
//      is named the moment the goto that closes it is picked; the caps that will stop it are printed
//      next to the run button rather than discovered by hitting one; and every run comes back with a
//      trace that says which condition matched on each execution and, when a cap fired, which cap.
//      "Flow ended" with no reason is how an operator concludes the target is broken when it was
//      their own flow.

const BUILDER = '/api/request-flow-builder';

const DETECTED_FLOW_LIMIT = 200;
const CAPTURE_LIMIT = 300;

// The server's placeholder grammar, character for character:
//   authFlowVarPattern = \{\{af:([A-Za-z0-9_]{1,64})(?:\|(raw|url|json))?\}\}
// Copied rather than approximated, because a client regex that matched MORE than the server's would
// report a reference the server does not see, and one that matched less would miss the failure this
// panel exists to catch.
const VAR_PATTERN = /\{\{af:([A-Za-z0-9_]{1,64})(?:\|(raw|url|json))?\}\}/g;

const EXTRACTION_SOURCES = [
  { value: 'body', label: 'Body' },
  { value: 'header', label: 'Header' },
  { value: 'cookie', label: 'Cookie' },
];
const EXTRACTION_DECODINGS = [
  { value: 'none', label: 'No decoding' },
  { value: 'html', label: 'HTML' },
  { value: 'url', label: 'URL' },
];

// How a flow was made, by the source the server stores with it.
const FLOW_SOURCES = { detected_flow: 'Built from detected flow', captures: 'Built from recorded requests' };

// ---------------------------------------------------------------------------
// Conditions: the vocabulary
//
// Structured controls, not an expression box. The operator is choosing from a small known set of
// fields, operators and actions, and a dropdown cannot produce a syntax error at 2am. The escape
// hatch is one field value (`raw`) that hands over a free-text expression, for the cases the
// dropdowns genuinely cannot say.
//
// ON SCREEN a rule is
//   { otherwise, field, key, op, value, expr, action, goto_step_id, message }
//
// ON THE WIRE it is the server's FlowCondition, which is a different thing entirely:
//   { when, then, target, message }
// where `when` is one string in the server's own expression grammar (`status == 302`,
// `header.Location ~ /login`, `*` for the catch-all) and `then` is the bare action word.
//
// conditionsToWire / conditionsFromWire below are the only two places that know both, and every
// call in and out of this screen goes through them. They exist because the two shapes share no
// field name at all: a rule sent in screen shape is stored as four empty strings, which is a step
// whose branching silently does nothing.
// ---------------------------------------------------------------------------

const CONDITION_FIELDS = [
  { value: 'status', label: 'Status', hint: 'The status code of the response' },
  { value: 'header', label: 'Header', hint: 'One header of the response, by its name' },
  { value: 'body', label: 'Body', hint: 'The body of the response' },
  { value: 'size', label: 'Body size', hint: 'The size of the body in bytes' },
  { value: 'time_ms', label: 'Response time', hint: 'How long the response took, in milliseconds' },
  { value: 'raw', label: 'Expression', hint: 'A test that you write yourself, for what the lists cannot say' },
];
const VALUE_EXAMPLES = { status: '200', size: 'bytes', time_ms: 'ms' };

const CONDITION_OPS = [
  { value: '==', label: 'is', needsValue: true },
  { value: '!=', label: 'is not', needsValue: true },
  { value: '>', label: '>', needsValue: true },
  { value: '>=', label: '>=', needsValue: true },
  { value: '<', label: '<', needsValue: true },
  { value: '<=', label: '<=', needsValue: true },
  { value: 'contains', label: 'contains', needsValue: true },
  { value: 'not_contains', label: 'does not contain', needsValue: true },
  { value: 'matches', label: 'matches (regex)', needsValue: true },
  { value: 'exists', label: 'is present', needsValue: false },
];

// Which operators each field offers. Narrow on purpose: `status contains` is not a question anybody
// means to ask, and offering it is offering a way to write a rule that never fires.
//
// THERE IS NO "is absent". The server treats a header that was not sent as ABSENT rather than as "",
// and absent matches nothing at all - not even `!=` or `does not contain`. So there is no expression
// in the grammar that is true when a header is missing, and offering the operator one would be
// offering a rule that can never fire. Test for the header being PRESENT and put what you wanted for
// the missing case in the OTHERWISE row.
const FIELD_OPS = {
  status: ['==', '!=', '>', '>=', '<', '<='],
  time_ms: ['>', '>=', '<', '<=', '==', '!='],
  size: ['>', '>=', '<', '<=', '==', '!='],
  header: ['exists', '==', '!=', 'contains', 'not_contains', 'matches'],
  body: ['contains', 'not_contains', 'matches', '==', '!='],
  raw: [],
};

// The screen's operator names, and the server's. `exists` has no operator of its own: it is written
// as a regular expression that matches any value the header could hold, which is true when the
// header is there and false when it is not, because absent never matches.
const OP_TO_WIRE = {
  '==': '==', '!=': '!=', '>': '>', '>=': '>=', '<': '<', '<=': '<=',
  contains: '~', not_contains: '!~', matches: '=~', exists: '=~',
};
const OP_FROM_WIRE = {
  '==': '==', '!=': '!=', '>': '>', '>=': '>=', '<': '<', '<=': '<=',
  '~': 'contains', '!~': 'not_contains', '=~': 'matches',
};
const EXISTS_PATTERN = '(?s).*';

const CONDITION_ACTIONS = [
  { value: 'continue', label: 'Continue' },
  { value: 'goto', label: 'Go to step' },
  { value: 'retry', label: 'Retry this step' },
  { value: 'stop', label: 'Stop the run' },
  { value: 'fail', label: 'Fail the run' },
];

// The loop protection the server enforces, mirrored here so it can be PRINTED next to the run
// button. These are fallbacks and they match ResolveFlowRunCaps' defaults exactly; the real numbers
// come off the flow's own `caps` object and win. They are not settings, and there is no control
// anywhere in this screen that turns one off.
const DEFAULT_LIMITS = {
  max_executed_steps: 50,
  max_per_step: 10,
  max_retries: 3,
  retry_delay_ms: 1000,
  wall_clock_s: 600,
};

// The server's field names for the same four numbers (FlowRunCaps in flowConditions.go). Read
// through this rather than assumed, because a cap printed from a default while the server enforces
// another is a promise this screen cannot keep.
const CAP_FIELDS = {
  max_executed_steps: 'max_executions',
  max_per_step: 'per_step_max_executions',
  max_retries: 'retry_cap',
  retry_delay_ms: 'retry_delay_ms',
  wall_clock_s: 'wall_clock_s',
};

const STATUS_MIN = 100;
const STATUS_MAX = 599;

const EMPTY_RULES = [];

const EMPTY_STEPS = [];

// The server writes some reasons in lower case, because they also stand inside longer texts.
const asSentence = (text) => {
  const said = String(text || '').trim();
  return said.charAt(0).toUpperCase() + said.slice(1);
};

const formatWait = (ms) => (ms % 1000 === 0 ? countOf(ms / 1000, 'seconds') : `${ms} ms`);

function byteLength(text) {
  if (!text) return 0;
  try {
    return new TextEncoder().encode(text).length;
  } catch (err) {
    return text.length;
  }
}

// Reads the request line off bytes that may be mid-edit and may not parse. Same tolerance as the
// server's requestFlowMethodOf: a step being typed still has to render in the list.
function parseRequestLine(raw) {
  const text = String(raw == null ? '' : raw);
  const firstLine = text.split(/\r\n|\n|\r/, 1)[0] || '';
  const bits = firstLine.trim().split(/\s+/);
  const method = (bits[0] || '').toUpperCase();
  const target = bits[1] || '';
  return { method, target };
}

// Every distinct {{af:NAME}} in these bytes, in the order they first appear.
function parsePlaceholders(raw) {
  const text = String(raw == null ? '' : raw);
  if (!text.includes('{{af:')) return [];
  const names = [];
  const seen = new Set();
  VAR_PATTERN.lastIndex = 0;
  let match = VAR_PATTERN.exec(text);
  while (match) {
    if (!seen.has(match[1])) {
      seen.add(match[1]);
      names.push(match[1]);
    }
    match = VAR_PATTERN.exec(text);
  }
  return names;
}

// ---------------------------------------------------------------------------
// The variable model
//
// Variables ARE the flow. A list of requests with no values carried between them is the repeater run
// four times. So every reference is classified against every definition, and the four ways a
// reference can be broken are named separately, because the fix is different for each one:
//
//   provider_off  the capture exists but its step is disarmed, so it will never run.  Arm it.
//   too_late      the capture exists but on a LATER step.                             Move it.
//   self          the step captures the value out of its own response, which does not
//                 exist yet at the moment the request is sent.                        Split it.
//   undefined     nothing captures it at all.                                         Add a rule.
//
// "N unresolved" would be true and useless. Naming the step that was supposed to produce the value
// is the difference between a warning and an instruction.
// ---------------------------------------------------------------------------

function buildVariableModel(steps, overrides) {
  const rawOf = (step) => (
    overrides && Object.prototype.hasOwnProperty.call(overrides, step.id)
      ? overrides[step.id]
      : (step.raw_request || '')
  );

  // name -> every step that captures it, in flow order.
  const definitions = new Map();
  steps.forEach((step) => {
    (step.extractions || []).forEach((rule) => {
      if (!rule || !rule.name) return;
      const list = definitions.get(rule.name) || [];
      list.push({
        stepId: step.id,
        order: step.step_order,
        stepName: step.name || '',
        enabled: !!step.enabled,
        optional: !!rule.optional,
      });
      definitions.set(rule.name, list);
    });
  });

  const byStep = new Map();
  let brokenSteps = 0;

  steps.forEach((step) => {
    const refs = parsePlaceholders(rawOf(step)).map((name) => {
      const all = definitions.get(name) || [];

      // Latest earlier ARMED definition wins: a disarmed step is skipped on replay, so its captures
      // never fire and it cannot be the provider of anything.
      const live = all.filter((d) => d.order < step.step_order && d.enabled);
      if (live.length) {
        const provider = live[live.length - 1];
        return { name, state: provider.optional ? 'optional' : 'ok', provider };
      }
      const off = all.filter((d) => d.order < step.step_order && !d.enabled);
      if (off.length) return { name, state: 'provider_off', provider: off[off.length - 1] };
      const self = all.filter((d) => d.order === step.step_order);
      if (self.length) return { name, state: 'self', provider: self[0] };
      const later = all.filter((d) => d.order > step.step_order);
      if (later.length) return { name, state: 'too_late', provider: later[0] };
      return { name, state: 'undefined', provider: null };
    });

    // What this step can legitimately reach for: every name an earlier armed step captures.
    const available = [];
    const seen = new Set();
    steps.forEach((earlier) => {
      if (earlier.step_order >= step.step_order || !earlier.enabled) return;
      (earlier.extractions || []).forEach((rule) => {
        if (!rule || !rule.name || seen.has(rule.name)) return;
        seen.add(rule.name);
        available.push({ name: rule.name, order: earlier.step_order, optional: !!rule.optional });
      });
    });

    const broken = refs.filter((r) => r.state !== 'ok' && r.state !== 'optional').length;
    if (broken > 0) brokenSteps += 1;
    byStep.set(step.id, { refs, available, broken });
  });

  return { definitions, byStep, brokenSteps };
}

function referenceProblem(ref) {
  const at = ref.provider ? `step ${ref.provider.order}` : '';
  switch (ref.state) {
    case 'ok':
      return '';
    case 'optional':
      return `From ${at}, where it can be missing. If it is missing, this step is not sent.`;
    case 'provider_off':
      return `Only ${at} reads this value, and it is turned off. Turn it on.`;
    case 'self':
      return 'This step reads the value from its own response, so it does not exist yet. Read it in an earlier step.';
    case 'too_late':
      return `It is read by ${at}, which is sent after this one. Move that step up.`;
    default:
      return 'No step reads this value, so this step is not sent. Read it in an earlier step.';
  }
}

// ---------------------------------------------------------------------------
// The condition model
//
// Three questions, answered without the network, over the LIVE editor state so every answer lands
// while the operator is still looking at the thing that caused it:
//
//   IS THIS RULE VALID?      A goto with nothing picked, a header test with no header name, a
//                            comparison with nothing to compare against. These block the save,
//                            because a half-written rule saved is a rule that fires wrong.
//
//   CAN THIS RULE EVER RUN?  First match wins, so `status >= 400` above `status == 403` means the
//                            403 rule is dead code. Proved rather than guessed: for `status` the
//                            matched set is computed exactly over 100..599 and tested for containment
//                            in what the rules above it already cover. Nothing is claimed unreachable
//                            unless it is.
//
//   DOES THIS GOTO CLOSE A LOOP?  The flow's steps plus its gotos form a graph. Fallthrough edges
//                            only ever point forward, so a cycle must contain a backward or self
//                            goto. Found by walk, reported by NAME, at the moment the goto is picked.
//                            Never blocked: a bounded retry loop is a legitimate thing to build. The
//                            operator just has to know they built one before they run it.
// ---------------------------------------------------------------------------

function fieldSpec(field) {
  return CONDITION_FIELDS.find((f) => f.value === field) || CONDITION_FIELDS[0];
}

function opSpec(op) {
  return CONDITION_OPS.find((o) => o.value === op) || null;
}

function opsForField(field) {
  const allowed = FIELD_OPS[field] || FIELD_OPS.status;
  return allowed.map((value) => opSpec(value)).filter(Boolean);
}

function blankRule() {
  return {
    otherwise: false,
    field: 'status',
    key: '',
    op: '==',
    value: '',
    expr: '',
    action: 'continue',
    goto_step_id: '',
    message: '',
  };
}

function catchAllRule() {
  return { ...blankRule(), otherwise: true, field: '', op: '' };
}

// ---------------------------------------------------------------------------
// Screen shape <-> wire shape
// ---------------------------------------------------------------------------

// How a value is written into an expression.
//
// The server takes everything after the operator, trims it, and strips ONE surrounding pair of
// matching quotes. There is no escape character, so quoting is used only where leaving it out would
// change the value, and never otherwise: an empty value (which is a parse error unquoted), a value
// with leading or trailing space (which would be trimmed away), and a value that already begins and
// ends with the same quote character (which would be unwrapped). Everything else, spaces and all,
// goes through as typed, because the server does not split the value on whitespace.
function quoteConditionValue(value) {
  const text = String(value == null ? '' : value);
  const wrapped = text.length >= 2
    && ((text[0] === '"' && text[text.length - 1] === '"')
      || (text[0] === "'" && text[text.length - 1] === "'"));
  if (text !== '' && text.trim() === text && !wrapped) return text;
  if (!text.includes('"')) return `"${text}"`;
  if (!text.includes("'")) return `'${text}'`;
  // Both quote characters are in the value, so there is no pair that can wrap it. Sent bare: the
  // server trims the ends, which is the only difference, and saying nothing would be worse than a
  // value whose surrounding spaces were dropped.
  return text;
}

function unquoteConditionValue(value) {
  const text = String(value == null ? '' : value).trim();
  if (text.length >= 2
    && ((text[0] === '"' && text[text.length - 1] === '"')
      || (text[0] === "'" && text[text.length - 1] === "'"))) {
    return text.slice(1, -1);
  }
  return text;
}

// One screen rule -> the server's `when` string.
function ruleToWhen(rule) {
  if (!rule) return '';
  // The catch-all keeps whatever spelling it arrived with (`*` or `else`), so re-saving an
  // untouched flow does not rewrite it and light up the unsaved badge.
  if (rule.otherwise) return rule.expr || '*';
  if (rule.field === 'raw') return String(rule.expr || '').trim();

  const field = rule.field === 'header' ? `header.${String(rule.key || '').trim()}` : rule.field;
  if (rule.op === 'exists') return `${field} =~ ${EXISTS_PATTERN}`;
  const op = OP_TO_WIRE[rule.op];
  if (!op) return '';
  return `${field} ${op} ${quoteConditionValue(rule.value)}`;
}

// The full list, in evaluation order, in the shape AddRequestFlowStep and UpdateRequestFlowStep
// decode. `target` is emitted for a goto and for nothing else: the server refuses a condition that
// names a target its action cannot use.
function conditionsToWire(rules) {
  return (Array.isArray(rules) ? rules : EMPTY_RULES).map((rule) => {
    const action = String((rule && rule.action) || 'continue');
    const out = { when: ruleToWhen(rule), then: action };
    if (action === 'goto' && rule.goto_step_id) out.target = String(rule.goto_step_id);
    if (rule && rule.message) out.message = String(rule.message);
    return out;
  });
}

// Only the shapes this screen's dropdowns can produce are decoded back into them. A step reference
// (`step.Login.status`), a quoted field, or anything hand-typed stays in the raw-expression box
// EXACTLY as the server holds it, which is the only way an expression this screen cannot draw
// survives being opened and saved again.
const WHEN_PATTERN = /^(status|body|size|time_ms|header\.[^\s=!<>~]+)\s*(>=|<=|==|!=|!~|=~|>|<|~)\s*([\s\S]*)$/;

function whenToRule(when) {
  const text = String(when == null ? '' : when).trim();
  if (!text) return { ...blankRule(), field: 'raw', expr: '' };
  if (text === '*' || text.toLowerCase() === 'else') {
    return { ...catchAllRule(), expr: text };
  }

  const match = WHEN_PATTERN.exec(text);
  if (!match) return { ...blankRule(), field: 'raw', expr: text };

  let field = match[1];
  let key = '';
  if (field.toLowerCase().startsWith('header.')) {
    key = field.slice('header.'.length).replace(/^["']|["']$/g, '');
    field = 'header';
  }
  let op = OP_FROM_WIRE[match[2]];
  let value = unquoteConditionValue(match[3]);
  if (field === 'header' && op === 'matches' && value === EXISTS_PATTERN) {
    op = 'exists';
    value = '';
  }
  // An operator the field does not offer (`body > 5`) is legal in the grammar and unrepresentable in
  // these dropdowns. Kept as raw rather than forced into a control that would rewrite it on save.
  if (!op || !(FIELD_OPS[field] || []).includes(op)) {
    return { ...blankRule(), field: 'raw', expr: text };
  }
  return { ...blankRule(), field, key, op, value };
}

// The server's FlowCondition list -> screen rules. `target` is resolved to a step id so the goto
// picker has something to select: the server accepts an id OR a name, and a flow authored elsewhere
// may well carry the name.
function conditionsFromWire(list, steps) {
  const rows = Array.isArray(list) ? list : EMPTY_RULES;
  if (!rows.length) return EMPTY_RULES;
  const all = Array.isArray(steps) ? steps : EMPTY_STEPS;
  const byName = new Map();
  all.forEach((step) => {
    const name = String((step && step.name) || '').trim().toLowerCase();
    if (!name) return;
    // Two steps of the same name is an ambiguity the server REFUSES rather than resolves, so it is
    // left unresolved here too and the goto reads as pointing at nothing.
    byName.set(name, byName.has(name) ? null : step.id);
  });

  return rows.map((cond) => {
    const rule = whenToRule(cond && cond.when);
    const action = String((cond && cond.then) || 'continue').trim().toLowerCase();
    rule.action = CONDITION_ACTIONS.some((a) => a.value === action) ? action : 'continue';
    rule.message = String((cond && cond.message) || '');
    if (rule.action === 'goto') {
      const target = String((cond && cond.target) || '').trim();
      const known = all.some((step) => step && step.id === target);
      rule.goto_step_id = known ? target : (byName.get(target.toLowerCase()) || target);
    }
    return rule;
  });
}

// Same reason canonicalExtractions exists: the server marks most of these `omitempty`, so a rule
// saved with otherwise:false and an empty message comes back with neither key. A naive stringify
// comparison then latches the "unsaved" badge on for the rest of the session.
function canonicalConditions(rules) {
  return JSON.stringify((rules || []).map((rule) => ({
    otherwise: !!rule.otherwise,
    field: rule.otherwise ? '' : (rule.field || 'status'),
    key: rule.key || '',
    op: rule.otherwise ? '' : (rule.op || ''),
    value: rule.value == null ? '' : String(rule.value),
    expr: rule.expr || '',
    action: rule.action || 'continue',
    goto_step_id: rule.goto_step_id || '',
    message: rule.message || '',
  })));
}

function stepLabel(step) {
  if (!step) return 'a deleted step';
  const name = step.name || parseRequestLine(step.raw_request).target || '';
  return `step ${step.step_order}${name ? ` (${name})` : ''}`;
}

function describeWhen(rule) {
  if (!rule) return '';
  if (rule.otherwise) return 'Otherwise';
  if (rule.field === 'raw') return `If ${rule.expr || '(nothing written yet)'}`;
  const spec = opSpec(rule.op);
  const left = rule.field === 'header'
    ? `header ${rule.key || '(no name)'}`
    : fieldSpec(rule.field).label.toLowerCase();
  if (spec && !spec.needsValue) return `If ${left} ${spec.label}`;
  const value = (rule.value == null || rule.value === '') ? '(no value)' : rule.value;
  return `If ${left} ${spec ? spec.label : '?'} ${value}`;
}

function describeThen(rule, labelOf) {
  if (!rule) return '';
  switch (rule.action) {
    case 'goto':
      return `go to ${rule.goto_step_id ? labelOf(rule.goto_step_id) : '(no step yet)'}`;
    case 'retry':
      return 'retry this step';
    case 'stop':
      return rule.message ? `stop the run: "${rule.message}"` : 'stop the run';
    case 'fail':
      return rule.message ? `fail the run: "${rule.message}"` : 'fail the run';
    default:
      return 'continue';
  }
}

function describeCondition(rule, labelOf) {
  return `${describeWhen(rule)}, ${describeThen(rule, labelOf)}`;
}

// Every status code this rule matches, as a flat mask over 100..599. Null when the rule cannot be
// modelled, and null is the honest answer: an unmodelled rule contributes nothing to coverage, so
// the only mistake it can cause is failing to report an unreachable rule, never inventing one.
function statusMask(op, value) {
  const target = Number(String(value == null ? '' : value).trim());
  if (!Number.isFinite(target)) return null;
  const mask = new Uint8Array(STATUS_MAX - STATUS_MIN + 1);
  for (let code = STATUS_MIN; code <= STATUS_MAX; code += 1) {
    let hit;
    switch (op) {
      case '==': hit = code === target; break;
      case '!=': hit = code !== target; break;
      case '>': hit = code > target; break;
      case '>=': hit = code >= target; break;
      case '<': hit = code < target; break;
      case '<=': hit = code <= target; break;
      default: return null;
    }
    if (hit) mask[code - STATUS_MIN] = 1;
  }
  return mask;
}

function maskIsEmpty(mask) {
  for (let i = 0; i < mask.length; i += 1) if (mask[i]) return false;
  return true;
}

function maskCoveredBy(mask, cover) {
  for (let i = 0; i < mask.length; i += 1) if (mask[i] && !cover[i]) return false;
  return true;
}

// The identity of a rule's left-hand side, for the "you already wrote this one" check. Actions are
// deliberately not part of it: two rules with the same test and different actions is exactly the
// mistake worth reporting, because only the first one will ever fire.
// The separator is a character no header name, operator or operator-typed value can contain, so two
// different rules cannot collide into one key. Built at runtime rather than written as a literal NUL
// byte in the source, which some tooling treats as the end of the file.
const RULE_KEY_SEP = String.fromCharCode(0);

function ruleTestKey(rule) {
  if (rule.otherwise) return 'otherwise';
  if (rule.field === 'raw') return `raw${RULE_KEY_SEP}${rule.expr || ''}`;
  return [
    rule.field || '', rule.key || '', rule.op || '',
    rule.value == null ? '' : String(rule.value),
  ].join(RULE_KEY_SEP);
}

// One step's rules, judged. Returns issues keyed by rule index plus the counts the badges need.
function analyzeConditionRules(rules, stepsById, selfStepId) {
  const list = Array.isArray(rules) ? rules : EMPTY_RULES;
  const issues = [];
  const add = (index, level, text, kind) => { issues.push({ index, level, text, kind: kind || '' }); };

  let catchAllAt = -1;
  const statusCover = new Uint8Array(STATUS_MAX - STATUS_MIN + 1);
  const statusRules = [];
  const seenTests = new Map();
  let blanketAt = -1;

  list.forEach((rule, index) => {
    const spec = opSpec(rule.op);

    // ---- validity ----------------------------------------------------------
    if (rule.otherwise) {
      if (catchAllAt >= 0) {
        add(index, 'error', 'A step can have only one Otherwise. Remove this one.');
      } else {
        catchAllAt = index;
        if (index !== list.length - 1) {
          add(index, 'error', 'Otherwise always matches, so the conditions below it are never checked. Move it to the end.');
        }
      }
    } else if (rule.field === 'raw') {
      if (!String(rule.expr || '').trim()) {
        add(index, 'error', 'Write the expression.');
      }
    } else {
      if (rule.field === 'header' && !String(rule.key || '').trim()) {
        add(index, 'error', 'Enter the name of the header.');
      }
      if (!spec) {
        add(index, 'error', `"${rule.op}" does not work with this field. Pick another comparison.`);
      } else if (spec.needsValue && String(rule.value == null ? '' : rule.value).trim() === '') {
        add(index, 'error', 'Enter the value to compare with.');
      } else if (spec.needsValue && ['>', '<', '>=', '<='].includes(rule.op)
        && !Number.isFinite(Number(String(rule.value).trim()))) {
        // The server refuses this at save time. Caught here so the reason arrives while the
        // operator is still looking at the box, rather than as a 400 after they press Save.
        add(index, 'error', `${rule.op} compares numbers, and "${String(rule.value).trim()}" is not a number. `
          + 'Use "is" or "contains" for text.');
      }
      if (spec && rule.op === 'matches' && String(rule.value || '').trim()) {
        try {
          // eslint-disable-next-line no-new
          new RegExp(String(rule.value));
        } catch (err) {
          add(index, 'warn', `This may not be a valid regular expression (${err.message}). The server uses RE2, `
            + 'which differs a little, so check it before you rely on it.');
        }
      }
    }

    // ---- the action --------------------------------------------------------
    if (rule.action === 'goto') {
      if (!rule.goto_step_id) {
        add(index, 'error', 'Pick the step to go to.');
      } else if (!stepsById.has(rule.goto_step_id)) {
        add(index, 'error', 'The step to go to was deleted. Pick another one.');
      } else {
        const target = stepsById.get(rule.goto_step_id);
        if (!target.enabled) {
          add(index, 'warn', `The run goes to ${stepLabel(target)}, which is turned off, so that step is not sent.`);
        }
        if (rule.goto_step_id === selfStepId) {
          add(index, 'warn', 'This goes to the same step again, until the run reaches one of its limits. To try '
            + 'again a few times, use "Retry this step".');
        }
      }
    }
    if ((rule.action === 'fail' || rule.action === 'stop') && !String(rule.message || '').trim()) {
      add(index, 'warn', 'Enter a reason. The run shows it when it ends here.');
    }

    // ---- reachability ------------------------------------------------------
    if (blanketAt >= 0) {
      add(index, 'warn', `Never checked: condition ${blanketAt + 1} above it always matches.`, 'unreachable');
    } else {
      const dupeAt = seenTests.get(ruleTestKey(rule));
      if (dupeAt != null) {
        add(index, 'warn', `Never used: condition ${dupeAt + 1} above it checks the same.`, 'unreachable');
      } else if (rule.field === 'status' && spec) {
        const mask = statusMask(rule.op, rule.value);
        if (mask && !maskIsEmpty(mask)) {
          if (maskCoveredBy(mask, statusCover)) {
            const single = statusRules.find((prior) => maskCoveredBy(mask, prior.mask));
            add(index, 'warn', single
              ? `Never used: condition ${single.index + 1} above it already matches these statuses.`
              : 'Never used: the conditions above it already match these statuses.',
            'unreachable');
          }
        } else if (mask && maskIsEmpty(mask)) {
          add(index, 'warn', 'No status code matches this, so it is never used.', 'unreachable');
        }
      }
    }

    if (rule.otherwise) blanketAt = blanketAt >= 0 ? blanketAt : index;
    if (seenTests.get(ruleTestKey(rule)) == null) seenTests.set(ruleTestKey(rule), index);
    if (!rule.otherwise && rule.field === 'status' && spec) {
      const mask = statusMask(rule.op, rule.value);
      if (mask) {
        statusRules.push({ index, rule, mask });
        for (let i = 0; i < mask.length; i += 1) if (mask[i]) statusCover[i] = 1;
      }
    }
  });

  const byIndex = new Map();
  issues.forEach((issue) => {
    const list2 = byIndex.get(issue.index) || [];
    list2.push(issue);
    byIndex.set(issue.index, list2);
  });

  return {
    rules: list,
    issues,
    byIndex,
    errors: issues.filter((i) => i.level === 'error').length,
    warnings: issues.filter((i) => i.level === 'warn').length,
    hasCatchAll: catchAllAt >= 0,
    catchAllAt,
  };
}

// The flow's graph, and any cycle in it.
//
// Edges: an explicit `goto`, an explicit `continue` to the next step, and the implicit fallthrough to
// the next step that exists whenever no rule is guaranteed to match. `retry` is NOT an edge: it is a
// self-loop by definition and it is the one loop the server bounds on purpose, so reporting it would
// put a cycle warning on every flow that uses the feature and train the operator to ignore the panel.
function findConditionCycles(steps) {
  const order = steps.map((s) => s.id);
  const known = new Set(order);
  const edges = new Map();

  steps.forEach((step, i) => {
    const next = i + 1 < order.length ? order[i + 1] : null;
    const out = [];
    let alwaysMatches = false;
    (step.conditions || EMPTY_RULES).forEach((rule) => {
      if (rule.otherwise) alwaysMatches = true;
      if (rule.action === 'goto' && rule.goto_step_id && known.has(rule.goto_step_id)) {
        out.push(rule.goto_step_id);
      } else if (rule.action === 'continue' && next) {
        out.push(next);
      }
    });
    if (!alwaysMatches && next) out.push(next);
    edges.set(step.id, Array.from(new Set(out)));
  });

  const colour = new Map();
  const path = [];
  const cycles = [];
  const seen = new Set();

  const visit = (id) => {
    colour.set(id, 1);
    path.push(id);
    (edges.get(id) || []).forEach((next) => {
      const state = colour.get(next) || 0;
      if (state === 1) {
        const from = path.indexOf(next);
        if (from >= 0) {
          const loop = path.slice(from).concat([next]);
          const key = Array.from(new Set(loop)).sort().join('|');
          if (!seen.has(key)) {
            seen.add(key);
            cycles.push(loop);
          }
        }
      } else if (state === 0) {
        visit(next);
      }
    });
    path.pop();
    colour.set(id, 2);
  };

  order.forEach((id) => { if (!colour.get(id)) visit(id); });
  return cycles;
}

// Everything the conditions UI needs, over the projected flow: the saved steps with the rules
// currently in the editor swapped in for the selected one, so picking a goto target warns about the
// loop it just closed before anything is saved.
function buildConditionModel(steps, selectedStepId, liveRules) {
  const projected = steps.map((step) => ({
    ...step,
    conditions: (step.id === selectedStepId ? liveRules : step.conditions) || EMPTY_RULES,
  }));
  const byId = new Map(projected.map((step) => [step.id, step]));
  const labelOf = (id) => stepLabel(byId.get(id));

  const byStep = new Map();
  let errorSteps = 0;
  let warnSteps = 0;
  let ruleCount = 0;

  projected.forEach((step) => {
    const analysis = analyzeConditionRules(step.conditions, byId, step.id);
    ruleCount += (step.conditions || EMPTY_RULES).length;
    if (analysis.errors > 0) errorSteps += 1;
    else if (analysis.warnings > 0) warnSteps += 1;
    byStep.set(step.id, analysis);
  });

  const cyclesByStep = new Map();
  const cycles = findConditionCycles(projected).map((loop) => {
    const entry = {
      ids: Array.from(new Set(loop)),
      text: loop.map(labelOf).join(' → '),
    };
    entry.ids.forEach((id) => {
      const list = cyclesByStep.get(id) || [];
      list.push(entry);
      cyclesByStep.set(id, list);
    });
    return entry;
  });

  return { byStep, cycles, cyclesByStep, errorSteps, warnSteps, ruleCount, labelOf, steps: projected };
}

// Pulls a human message out of whatever the framework returned. Every handler in this feature answers
// a failure with {error: code, message: text}, so message comes first.
async function apiJSON(url, options) {
  const res = await fetch(url, options);
  const body = await res.text();
  let data = null;
  try { data = body ? JSON.parse(body) : null; } catch (err) { data = null; }
  if (!res.ok) {
    const message = (data && (data.message || data.error)) || body || `The framework returned ${res.status}`;
    const failure = new Error(message);
    failure.status = res.status;
    throw failure;
  }
  return data;
}

const jsonPost = (payload) => ({
  method: 'POST',
  headers: { 'Content-Type': 'application/json' },
  body: JSON.stringify(payload),
});

const jsonPut = (payload) => ({
  method: 'PUT',
  headers: { 'Content-Type': 'application/json' },
  body: JSON.stringify(payload),
});

// Renders the stored response the way the repeater renders one: the status line, the headers as they
// came back, a blank line, then the body. A step that has never run says so rather than showing an
// empty pane that looks like an empty response.
function renderRawResponse(step) {
  if (!step) return '';
  const status = step.response_status;
  const headers = step.response_headers || {};
  const names = Object.keys(headers).sort((a, b) => a.localeCompare(b));
  if (!status && names.length === 0 && !step.response_body) return '';
  const lines = [`HTTP/1.1 ${status || 0}`];
  names.forEach((name) => {
    const values = Array.isArray(headers[name]) ? headers[name] : [headers[name]];
    values.forEach((value) => { lines.push(`${name}: ${value}`); });
  });
  lines.push('');
  lines.push(step.response_body || '');
  return lines.join('\n');
}

// Compares a rule set the way the SERVER stores it: every field present, in a fixed order.
//
// AuthFlowExtraction marks source_key, pattern, decode_as and optional `omitempty`, so a rule saved
// with optional false comes back with no `optional` key at all. A naive JSON.stringify comparison
// then reads {optional:false} as different from {} and the "unsaved" badge latches on the moment an
// operator turns an optional switch on and off again. A badge that is always lit is a badge nobody
// reads, which costs the one time it means something.
function canonicalExtractions(rules) {
  return JSON.stringify((rules || []).map((rule) => ({
    name: rule.name || '',
    source: rule.source || '',
    source_key: rule.source_key || '',
    pattern: rule.pattern || '',
    decode_as: rule.decode_as || 'none',
    optional: !!rule.optional,
  })));
}

// initialFlowId is the receiving end of "Edit as flow" in the Request Flows modal: that screen
// creates a built flow out of a detected one and hands the new id over, so the operator arrives
// looking at their flow rather than at a list they have to find it in. Ignored when absent, which is
// every other way this modal is opened.
export const RequestFlowBuilderModal = ({ show, handleClose, activeTarget, initialFlowId }) => {
  const targetId = activeTarget && activeTarget.id;

  // Which screen the main area is showing. 'build' is the three columns; the other two take the
  // whole width because both are a list the operator has to read before picking from it, and a
  // picker squeezed into a 260px column is a picker nobody uses.
  const [mode, setMode] = useState('build');

  // Left column.
  const [flows, setFlows] = useState([]);
  const [flowsLoading, setFlowsLoading] = useState(false);
  const [flowsError, setFlowsError] = useState('');
  const [selectedFlowId, setSelectedFlowId] = useState(null);
  const [creating, setCreating] = useState(false);
  const [newFlowName, setNewFlowName] = useState('');

  // Middle and right columns.
  const [detail, setDetail] = useState(null);
  const [detailLoading, setDetailLoading] = useState(false);
  const [detailError, setDetailError] = useState('');
  const [selectedStepId, setSelectedStepId] = useState(null);
  const detailSeq = useRef(0);

  // The editor.
  const [buffer, setBuffer] = useState('');
  const [loadedBuffer, setLoadedBuffer] = useState('');
  const [eol, setEol] = useState('CRLF');
  const [rawMode, setRawMode] = useState(false);
  const [stepName, setStepName] = useState('');
  const [extractions, setExtractions] = useState([]);
  // The selected step's condition rules, live. Edited here, analysed here, saved with the bytes.
  const [conditions, setConditions] = useState([]);
  // Which of the two panels under the editor is showing. Both carry their own warning count on the
  // tab, so a problem in the one that is hidden is still visible.
  const [stepPanel, setStepPanel] = useState('variables');
  const editorRef = useRef(null);
  // What the editor was last loaded FROM: the step id and the stored content itself, not just the
  // id. See the load effect for why the content has to be in it.
  const loadedKeyRef = useRef(null);

  // Flow-level fields.
  const [baseUrl, setBaseUrl] = useState('');
  const [loadedBaseUrl, setLoadedBaseUrl] = useState('');

  // Action feedback. `notice` is what the server said (the seed summary, the replay note);
  // `actionError` is what went wrong. Both are dismissible and neither is an alert.
  const [notice, setNotice] = useState('');
  const [actionError, setActionError] = useState('');
  const [busy, setBusy] = useState('');
  const [lastRun, setLastRun] = useState(null);
  const [dryRun, setDryRun] = useState(null);
  // The last run from this window, and whether the right pane shows it or the response of the step.
  const [flowRun, setFlowRun] = useState(null);
  const [answerTab, setAnswerTab] = useState('response');

  // Seed picker.
  const [detectedQuery, setDetectedQuery] = useState('');
  const [detectedFlows, setDetectedFlows] = useState([]);
  const [detectedLoading, setDetectedLoading] = useState(false);
  const [detectedError, setDetectedError] = useState('');
  const [seedFlowId, setSeedFlowId] = useState(null);
  const [seedName, setSeedName] = useState('');
  const [seedIncludeAll, setSeedIncludeAll] = useState(false);
  const detectedSeq = useRef(0);

  // Capture picker.
  const [captureQuery, setCaptureQuery] = useState('');
  const [captures, setCaptures] = useState([]);
  const [capturesLoading, setCapturesLoading] = useState(false);
  const [capturesError, setCapturesError] = useState('');
  const captureSeq = useRef(0);

  // THE ONE PLACE THE WIRE SHAPE IS TRANSLATED IN. Every step row keeps its bytes, its extractions
  // and its response exactly as the server sent them; only `conditions` is rewritten, from the
  // server's {when,then,target,message} into the rules the controls below are built from. From here
  // down, "a condition" means a screen rule everywhere, and conditionsToWire in saveStep is the only
  // way back out.
  const steps = useMemo(() => {
    const rows = detail && Array.isArray(detail.steps) ? detail.steps : EMPTY_STEPS;
    if (!rows.length) return EMPTY_STEPS;
    return rows.map((step) => ({
      ...step,
      conditions: conditionsFromWire(step && step.conditions, rows),
    }));
  }, [detail]);

  const selectedStep = useMemo(
    () => steps.find((s) => s.id === selectedStepId) || null,
    [steps, selectedStepId]
  );

  const dirty = selectedStep
    ? (buffer !== loadedBuffer
      || stepName !== (selectedStep.name || '')
      || canonicalExtractions(extractions) !== canonicalExtractions(selectedStep.extractions)
      || canonicalConditions(conditions) !== canonicalConditions(selectedStep.conditions))
    : false;

  // The loop protection actually in force.
  //
  // The server publishes it as `caps` (FlowRunCaps), under its own field names, on the preview and
  // on the flow detail. Those numbers win; the constants are a fallback for a build that does not
  // send them. Either way these are facts to be printed, not settings, and nothing on this screen
  // turns one off.
  const limits = useMemo(() => {
    const caps = (dryRun && dryRun.caps) || (detail && detail.caps) || null;
    const out = { ...DEFAULT_LIMITS };
    if (caps) {
      Object.keys(CAP_FIELDS).forEach((ours) => {
        const value = Number(caps[CAP_FIELDS[ours]]);
        if (Number.isFinite(value) && value > 0) out[ours] = value;
      });
    }
    return out;
  }, [detail, dryRun]);

  // Held in a ref so the guard can be read from callbacks that must not re-arm on every keystroke.
  const dirtyRef = useRef(false);
  useEffect(() => { dirtyRef.current = dirty; }, [dirty]);

  const confirmDiscard = useCallback(async () => {
    if (!dirtyRef.current) return true;
    return confirmDialog({
      title: 'Discard your changes?',
      message: 'The changes of this step are not saved.',
      confirmLabel: 'Discard changes',
      variant: 'warning',
    });
  }, []);

  // The analysis, run over the LIVE buffer for the step being edited so a placeholder typed a second
  // ago is judged, not the copy last written to the database.
  const variableModel = useMemo(() => {
    const overrides = {};
    if (selectedStepId) {
      overrides[selectedStepId] = buffer;
    }
    // The extraction rules being edited count too: adding a capture on step two should clear the
    // warning on step three before it is saved, otherwise the operator saves blind.
    const projected = steps.map((s) => (
      s.id === selectedStepId ? { ...s, extractions } : s
    ));
    return buildVariableModel(projected, overrides);
  }, [steps, selectedStepId, buffer, extractions]);

  // The same trick, for conditions: the rules in the editor are projected onto the saved flow, so a
  // goto picked a second ago is judged rather than the copy last written to the database.
  const conditionModel = useMemo(
    () => buildConditionModel(steps, selectedStepId, conditions),
    [steps, selectedStepId, conditions]
  );

  const stepConditions = selectedStepId ? conditionModel.byStep.get(selectedStepId) : null;
  const stepCycles = selectedStepId ? (conditionModel.cyclesByStep.get(selectedStepId) || EMPTY_RULES) : EMPTY_RULES;

  // Why the save is refused, in one sentence, next to the button. A structural error saved is a rule
  // that fires wrong against a live target, and the server's rejection arrives too late to be useful.
  const conditionBlocker = useMemo(() => {
    if (!stepConditions || stepConditions.errors === 0) return '';
    const first = stepConditions.issues.find((issue) => issue.level === 'error');
    return first ? `Condition ${first.index + 1}: ${first.text}` : '';
  }, [stepConditions]);

  const previewByStep = useMemo(() => {
    const map = new Map();
    const rows = (detail && Array.isArray(detail.preview)) ? detail.preview : [];
    rows.forEach((row) => { map.set(row.step_id, row); });
    return map;
  }, [detail]);

  // What a replay would actually send, derived from the server's own preview rows so this cannot
  // disagree with the dry run.
  const sendSummary = useMemo(() => {
    const rows = (detail && Array.isArray(detail.preview)) ? detail.preview : [];
    const sendable = rows.filter((row) => row.enabled && !row.refusal);
    const hosts = Array.from(new Set(sendable.map((row) => row.host).filter(Boolean))).sort();
    return {
      willSend: sendable.length,
      skipped: rows.length - sendable.length,
      outOfScope: rows.filter((row) => !row.in_scope).length,
      hosts,
    };
  }, [detail]);

  // -------------------------------------------------------------------------
  // Loaders
  // -------------------------------------------------------------------------

  const loadFlows = useCallback(async (selectId) => {
    if (!targetId) return;
    setFlowsLoading(true);
    try {
      const data = await apiJSON(`${BUILDER}/${targetId}/flows`);
      const rows = Array.isArray(data && data.flows) ? data.flows : [];
      setFlows(rows);
      setFlowsError('');
      if (selectId) setSelectedFlowId(selectId);
    } catch (err) {
      setFlowsError(err.message);
    } finally {
      setFlowsLoading(false);
    }
  }, [targetId]);

  const loadFlowDetail = useCallback(async (flowId) => {
    if (!flowId) return;
    const seq = detailSeq.current + 1;
    detailSeq.current = seq;
    setDetailLoading(true);
    try {
      const data = await apiJSON(`${BUILDER}/flow/${flowId}`);
      if (seq !== detailSeq.current) return;
      setDetail(data);
      setDetailError('');
      setBaseUrl((data.flow && data.flow.base_url) || '');
      setLoadedBaseUrl((data.flow && data.flow.base_url) || '');
    } catch (err) {
      if (seq !== detailSeq.current) return;
      setDetailError(err.message);
      // A failed load of a DIFFERENT flow must not leave the previous one on screen pretending to
      // be it, and a failed refresh of the SAME flow must not destroy what is already right.
      setDetail((prev) => (prev && prev.flow && prev.flow.id === flowId ? prev : null));
    } finally {
      if (seq === detailSeq.current) setDetailLoading(false);
    }
  }, []);

  const loadDetectedFlows = useCallback(async (text) => {
    if (!targetId) return;
    const seq = detectedSeq.current + 1;
    detectedSeq.current = seq;
    setDetectedLoading(true);
    try {
      const data = await apiJSON(
        `/api/replay-request/${targetId}/flows?q=${encodeURIComponent(text)}&limit=${DETECTED_FLOW_LIMIT}`
      );
      if (seq !== detectedSeq.current) return;
      if (data && typeof data.error === 'string' && data.error) {
        setDetectedError(data.error);
        return;
      }
      // The list also holds the built flows, and only a detected one can be copied.
      setDetectedFlows((Array.isArray(data && data.flows) ? data.flows : []).filter((flow) => flowKindOf(flow) !== 'built'));
      setDetectedError('');
    } catch (err) {
      if (seq === detectedSeq.current) setDetectedError(err.message);
    } finally {
      if (seq === detectedSeq.current) setDetectedLoading(false);
    }
  }, [targetId]);

  const loadCaptures = useCallback(async (text) => {
    if (!targetId) return;
    const seq = captureSeq.current + 1;
    captureSeq.current = seq;
    setCapturesLoading(true);
    try {
      const data = await apiJSON(
        `/api/replay-request/${targetId}/captures?q=${encodeURIComponent(text)}&limit=${CAPTURE_LIMIT}`
      );
      if (seq !== captureSeq.current) return;
      if (data && typeof data.error === 'string' && data.error) {
        setCapturesError(data.error);
        return;
      }
      const rows = Array.isArray(data)
        ? data
        : ((data && (data.captures || data.results || data.rows)) || []);
      setCaptures(rows);
      setCapturesError('');
    } catch (err) {
      if (seq === captureSeq.current) setCapturesError(err.message);
    } finally {
      if (seq === captureSeq.current) setCapturesLoading(false);
    }
  }, [targetId]);

  // Fresh open, fresh target, fresh everything. A previous target's flow left on screen is a request
  // sent to the wrong host the moment somebody hits Replay.
  useEffect(() => {
    setMode('build');
    setFlows([]);
    setFlowsError('');
    // The handover wins over the reset. Opening with an initialFlowId means somebody just built
    // this flow and asked to edit it; clearing it here and letting the list load empty would drop
    // them exactly where the handover exists to avoid.
    setSelectedFlowId(show ? (initialFlowId || null) : null);
    setCreating(false);
    setNewFlowName('');
    setDetail(null);
    setDetailError('');
    setSelectedStepId(null);
    setBuffer('');
    setLoadedBuffer('');
    setStepName('');
    setExtractions([]);
    setConditions([]);
    setStepPanel('variables');
    setBaseUrl('');
    setLoadedBaseUrl('');
    setRawMode(false);
    setNotice('');
    setActionError('');
    setLastRun(null);
    setDryRun(null);
    setFlowRun(null);
    setAnswerTab('response');
    setDetectedFlows([]);
    setDetectedQuery('');
    setSeedFlowId(null);
    setSeedName('');
    setSeedIncludeAll(false);
    setCaptures([]);
    setCaptureQuery('');
    if (show && targetId) loadFlows();
  }, [show, targetId, initialFlowId, loadFlows]);

  useEffect(() => {
    if (!show || !selectedFlowId) return;
    loadFlowDetail(selectedFlowId);
  }, [show, selectedFlowId, loadFlowDetail]);

  // Debounced, because both boxes filter the whole capture corpus.
  useEffect(() => {
    if (!show || mode !== 'seed') return undefined;
    const timer = setTimeout(() => { loadDetectedFlows(detectedQuery); }, 300);
    return () => clearTimeout(timer);
  }, [show, mode, detectedQuery, loadDetectedFlows]);

  useEffect(() => {
    if (!show || mode !== 'capture') return undefined;
    const timer = setTimeout(() => { loadCaptures(captureQuery); }, 300);
    return () => clearTimeout(timer);
  }, [show, mode, captureQuery, loadCaptures]);

  // Loading a step into the editor.
  //
  // The guard is the whole point of this effect and it keys on the step's CONTENT, not on its id.
  // Keying on the id alone is wrong in both directions:
  //
  //   Too sticky. After a save, the framework hands back what it actually STORED, which is not what
  //   was sent to it unless raw mode was on: normalizeRawRequest repairs the framing and recomputes
  //   Content-Length. With an id guard, the re-fetch that follows the save renders once while the
  //   flow is still the pre-save copy, that render re-arms the guard against the OLD bytes, and the
  //   server's version arrives to find the guard already satisfied. The pane then shows bytes that
  //   are not what will be sent, with no "unsaved" marker, which is exactly the thing invariant 3
  //   exists to prevent.
  //
  //   Too eager. Nulling the guard by hand to defeat that, which is what an id guard forces, throws
  //   away an unsaved buffer every time anything refreshes the flow: a replay, an arm, a move.
  //
  // Content answers both. A refresh that did not change this step's stored bytes, name or capture
  // rules is not a reload, so an edit in progress survives a replay of the whole flow. A refresh
  // that DID change them is the framework telling the operator what it stored, and that always wins,
  // because the alternative is showing them their own copy of bytes the framework rewrote.
  useEffect(() => {
    if (!selectedStep) {
      loadedKeyRef.current = null;
      setBuffer('');
      setLoadedBuffer('');
      setStepName('');
      setExtractions([]);
      setConditions([]);
      return;
    }
    const raw = selectedStep.raw_request || '';
    const key = [
      selectedStep.id,
      raw,
      selectedStep.name || '',
      canonicalExtractions(selectedStep.extractions),
      canonicalConditions(selectedStep.conditions),
    ].join('\u0000');
    if (loadedKeyRef.current === key) return;
    loadedKeyRef.current = key;
    setBuffer(raw);
    setLoadedBuffer(raw);
    setEol(raw.includes('\r\n') ? 'CRLF' : 'LF');
    setStepName(selectedStep.name || '');
    setExtractions((selectedStep.extractions || []).map((rule) => ({ ...rule })));
    // Merged onto a blank rule so a server row that omits an empty field still arrives with every
    // control bound to a defined value, rather than React flipping an input from uncontrolled to
    // controlled the first time it is touched.
    setConditions((selectedStep.conditions || []).map((rule) => ({ ...blankRule(), ...rule })));
  }, [selectedStep]);

  // -------------------------------------------------------------------------
  // Actions
  // -------------------------------------------------------------------------

  const run = useCallback(async (label, fn) => {
    setBusy(label);
    setActionError('');
    try {
      await fn();
    } catch (err) {
      setActionError(err.message);
    } finally {
      setBusy('');
    }
  }, []);

  const selectFlow = async (flowId) => {
    if (flowId === selectedFlowId) return;
    if (!(await confirmDiscard())) return;
    setSelectedFlowId(flowId);
    setSelectedStepId(null);
    setNotice('');
    setActionError('');
    setLastRun(null);
    setDryRun(null);
    // A trace belongs to the flow that produced it. Left on screen across a flow change it is a
    // record of somebody else's run wearing this flow's name.
    setFlowRun(null);
    setAnswerTab('response');
  };

  const selectStep = async (stepId) => {
    if (stepId === selectedStepId) return;
    if (!(await confirmDiscard())) return;
    setSelectedStepId(stepId);
  };

  const createBlankFlow = () => run('create', async () => {
    const name = newFlowName.trim();
    if (!name) {
      setActionError('Enter a name for the flow.');
      return;
    }
    const flow = await apiJSON(`${BUILDER}/${targetId}/flows`, jsonPost({ name, description: '', base_url: '' }));
    setCreating(false);
    setNewFlowName('');
    setNotice('The flow is ready. Set its base URL, then add steps.');
    setSelectedStepId(null);
    await loadFlows(flow && flow.id);
  });

  const seedFromDetectedFlow = () => run('seed', async () => {
    if (!seedFlowId) {
      setActionError('Pick a flow to copy.');
      return;
    }
    const data = await apiJSON(`${BUILDER}/${targetId}/from-flow`, jsonPost({
      flow_id: seedFlowId,
      name: seedName.trim(),
      include_all: seedIncludeAll,
    }));
    setMode('build');
    setSeedFlowId(null);
    setSeedName('');
    setSeedIncludeAll(false);
    setCreating(false);
    setNewFlowName('');
    setSelectedStepId(null);
    // Whatever the server says about the seed goes on screen and stays until dismissed.
    setNotice((data && data.note) || 'The flow was copied. You can change every step.');
    await loadFlows(data && data.flow && data.flow.id);
  });

  const [pendingDeleteFlow, setPendingDeleteFlow] = useState(null);
  const [pendingDeleteStep, setPendingDeleteStep] = useState(null);

  const deleteFlow = (flow) => {
    setPendingDeleteFlow(flow);
  };

  const confirmDeleteFlow = () => {
    if (!pendingDeleteFlow) return;
    const flow = pendingDeleteFlow;
    setPendingDeleteFlow(null);
    run('delete-flow', async () => {
      await apiJSON(`${BUILDER}/flow/${flow.id}`, { method: 'DELETE' });
      if (flow.id === selectedFlowId) {
        setSelectedFlowId(null);
        setSelectedStepId(null);
        setDetail(null);
      }
      await loadFlows();
    });
  };

  const saveBaseUrl = () => run('base-url', async () => {
    await apiJSON(`${BUILDER}/flow/${selectedFlowId}`, jsonPut({ base_url: baseUrl }));
    setLoadedBaseUrl(baseUrl);
    await loadFlowDetail(selectedFlowId);
    await loadFlows();
  });

  // Every "add" moves the selection to the new step, so each one asks before abandoning bytes the
  // operator typed into the step they are leaving.
  const selectNewStep = (step) => {
    if (!step) return;
    setSelectedStepId(step.id);
  };

  const addBlankStep = async () => {
    if (!(await confirmDiscard())) return;
    // A step with no Host header cannot be sent, and the server refuses to store one rather than
    // keeping bytes that will never work. So the template takes its Host from the flow's base URL,
    // and when there is none the operator is told what to fill in instead of being handed a parse
    // error from the other end.
    let host = '';
    try { host = new URL(baseUrl).host; } catch (err) { host = ''; }
    if (!host) {
      setActionError('Set the base URL first. An empty step takes its host from there.');
      return;
    }
    const raw = `GET / HTTP/1.1\r\nHost: ${host}\r\nAccept: */*\r\n\r\n`;
    run('add-step', async () => {
      const data = await apiJSON(`${BUILDER}/flow/${selectedFlowId}/steps`, jsonPost({
        name: 'GET /', raw_request: raw,
      }));
      await loadFlowDetail(selectedFlowId);
      selectNewStep(data && data.step);
    });
  };

  const addStepFromCapture = async (captureId) => {
    if (!(await confirmDiscard())) return;
    run('add-step', async () => {
      const data = await apiJSON(`${BUILDER}/flow/${selectedFlowId}/steps`,
        jsonPost({ capture_id: captureId }));
      setMode('build');
      await loadFlowDetail(selectedFlowId);
      selectNewStep(data && data.step);
      setNotice('');
    });
  };

  const duplicateStep = async (step) => {
    if (!(await confirmDiscard())) return;
    // The copy inherits the original's on/off state verbatim. That switch is the operator's, and a
    // duplicate that quietly changed it would be this screen editing their flow behind their back.
    run('duplicate', async () => {
      const data = await apiJSON(`${BUILDER}/flow/${selectedFlowId}/steps`, jsonPost({
        name: `${step.name || 'step'} (copy)`,
        raw_request: step.raw_request,
        extractions: step.extractions || [],
        enabled: step.enabled,
      }));
      await loadFlowDetail(selectedFlowId);
      selectNewStep(data && data.step);
      setNotice('The copy is at the end of the flow. Move it where you want it.');
    });
  };

  const deleteStep = (step) => {
    setPendingDeleteStep(step);
  };

  const confirmDeleteStep = () => {
    if (!pendingDeleteStep) return;
    const step = pendingDeleteStep;
    setPendingDeleteStep(null);
    run('delete-step', async () => {
      await apiJSON(`${BUILDER}/steps/${step.id}`, { method: 'DELETE' });
      if (step.id === selectedStepId) {
        setSelectedStepId(null);
      }
      await loadFlowDetail(selectedFlowId);
      await loadFlows();
    });
  };

  const moveStep = (step, delta) => run('move', async () => {
    const to = step.step_order + delta;
    if (to < 1 || to > steps.length) return;
    await apiJSON(`${BUILDER}/steps/${step.id}/move`, jsonPost({ to_position: to }));
    await loadFlowDetail(selectedFlowId);
  });

  // Arming a step touches only the `enabled` column, so the editor is deliberately left alone: the
  // bytes on screen are still this step's bytes and there is nothing to re-read.
  const toggleStep = (step) => run('toggle', async () => {
    await apiJSON(`${BUILDER}/steps/${step.id}`, jsonPut({ enabled: !step.enabled }));
    await loadFlowDetail(selectedFlowId);
    await loadFlows();
  });

  // The one place the editor is reloaded UNCONDITIONALLY, and it has to be: unless raw mode is on,
  // the server normalises what it stores, so the bytes it now holds are not necessarily the bytes
  // that were sent to it. Showing the operator their own copy afterwards would hide a Content-Length
  // the framework rewrote.
  const saveStep = () => run('save-step', async () => {
    await apiJSON(`${BUILDER}/steps/${selectedStepId}`, jsonPut({
      name: stepName,
      raw_request: buffer,
      extractions,
      // Translated on the way out. The server decodes []FlowCondition; a screen rule posted as-is
      // decodes into an empty condition on every field, which is a step that reads as branching in
      // this list and runs straight through at the target.
      conditions: conditionsToWire(conditions),
      raw_mode: rawMode,
    }));
    await loadFlowDetail(selectedFlowId);
    await loadFlows();
  });

  const previewFlow = () => run('preview', async () => {
    const data = await apiJSON(`${BUILDER}/flow/${selectedFlowId}/preview`);
    setDryRun({ ...data, at: new Date().toISOString() });
  });

  const replayFlow = () => run('replay-flow', async () => {
    const data = await apiJSON(`${BUILDER}/flow/${selectedFlowId}/replay`, jsonPost({}));
    setDetail((prev) => ({
      ...(prev || {}),
      flow: data.flow,
      steps: data.steps,
      scope_boundary: data.scope_boundary,
      // The replay does not return preview rows, and keeping the old ones would be right anyway:
      // nothing about the flow's shape changed, only its responses.
      preview: (prev && prev.preview) || [],
    }));
    setLastRun({
      at: new Date().toISOString(),
      refused_hosts: (data && data.refused_hosts) || [],
      scope_boundary: data && data.scope_boundary,
    });
    // The pane switches by itself, because the run is the answer to the button that was just pressed.
    setFlowRun((data && data.run) || null);
    setAnswerTab('run');
    await loadFlows();
  });

  const replayStep = (step) => run('replay-step', async () => {
    const data = await apiJSON(`${BUILDER}/steps/${step.id}/replay`, jsonPost({}));
    await loadFlowDetail(selectedFlowId);
    setAnswerTab('response');
    if (data && data.replay_error) {
      setActionError(`${data.replay_error} ${data.replay_note || ''}`.trim());
    }
  });

  // -------------------------------------------------------------------------
  // Editor plumbing
  // -------------------------------------------------------------------------

  // The browser gives every line break back as \n. applyTextEdit puts the edit into the text it was
  // made in, so nothing changes except what was typed.
  const handleBufferChange = (event) => {
    const typed = event.target.value;
    setBuffer((prev) => applyTextEdit(prev, typed, eol === 'CRLF' ? '\r\n' : '\n'));
  };

  const changeEol = (next) => {
    setEol(next);
    setBuffer((prev) => (next === 'CRLF'
      ? prev.replace(/\r\n|\r|\n/g, '\r\n')
      : prev.replace(/\r\n|\r/g, '\n')));
  };

  const insertPlaceholder = (name) => {
    const area = editorRef.current;
    const token = `{{af:${name}}}`;
    if (!area) {
      setBuffer((prev) => prev + token);
      return;
    }
    const start = area.selectionStart;
    const end = area.selectionEnd;
    // The cursor counts a line break as one character, the buffer may hold two.
    const typed = area.value.slice(0, start) + token + area.value.slice(end);
    setBuffer((prev) => applyTextEdit(prev, typed, eol === 'CRLF' ? '\r\n' : '\n'));
    window.requestAnimationFrame(() => {
      area.focus();
      area.setSelectionRange(start + token.length, start + token.length);
    });
  };

  const updateExtraction = (index, patch) => {
    setExtractions((prev) => prev.map((rule, i) => (i === index ? { ...rule, ...patch } : rule)));
  };

  const addExtraction = () => {
    setExtractions((prev) => prev.concat([{
      name: '', source: 'body', source_key: '', pattern: '', decode_as: 'none', optional: false,
    }]));
  };

  const removeExtraction = (index) => {
    setExtractions((prev) => prev.filter((_, i) => i !== index));
  };

  // -------------------------------------------------------------------------
  // Condition plumbing
  //
  // The catch-all can only ever be last, and that is enforced HERE rather than reported afterwards:
  // a new rule is inserted above it, it cannot be moved, nothing can be moved past it, and there can
  // only be one. An operator cannot get the order wrong by clicking, so the only way to see the
  // "OTHERWISE has to be last" error is data that came from somewhere else.
  // -------------------------------------------------------------------------

  const catchAllIndex = conditions.findIndex((rule) => rule && rule.otherwise);

  const updateCondition = (index, patch) => {
    setConditions((prev) => prev.map((rule, i) => (i === index ? { ...rule, ...patch } : rule)));
  };

  // Changing the field re-points the operator at an operator that field understands. Leaving a stale
  // `contains` on a status field would render a rule that reads fine and matches nothing.
  const changeConditionField = (index, field) => {
    const allowed = FIELD_OPS[field] || [];
    setConditions((prev) => prev.map((rule, i) => {
      if (i !== index) return rule;
      const keepOp = allowed.includes(rule.op) ? rule.op : (allowed[0] || '');
      return { ...rule, field, op: keepOp, key: field === 'header' ? rule.key : '' };
    }));
  };

  const addCondition = () => {
    setConditions((prev) => {
      const at = prev.findIndex((rule) => rule && rule.otherwise);
      const rule = blankRule();
      if (at < 0) return prev.concat([rule]);
      return prev.slice(0, at).concat([rule], prev.slice(at));
    });
    setStepPanel('conditions');
  };

  const addCatchAll = () => {
    setConditions((prev) => (prev.some((rule) => rule && rule.otherwise)
      ? prev
      : prev.concat([catchAllRule()])));
    setStepPanel('conditions');
  };

  const removeCondition = (index) => {
    setConditions((prev) => prev.filter((_, i) => i !== index));
  };

  // Only reachable from data this screen could not have produced: nothing here can put a rule below
  // the catch-all. It exists so the error has a fix next to it rather than being a dead end.
  const moveCatchAllLast = () => {
    setConditions((prev) => {
      const at = prev.findIndex((rule) => rule && rule.otherwise);
      if (at < 0 || at === prev.length - 1) return prev;
      const next = prev.slice();
      const [moved] = next.splice(at, 1);
      next.push(moved);
      return next;
    });
  };

  const moveCondition = (index, delta) => {
    setConditions((prev) => {
      const to = index + delta;
      if (to < 0 || to >= prev.length) return prev;
      if (prev[index] && prev[index].otherwise) return prev;
      if (prev[to] && prev[to].otherwise) return prev;
      const next = prev.slice();
      const [moved] = next.splice(index, 1);
      next.splice(to, 0, moved);
      return next;
    });
  };

  // -------------------------------------------------------------------------
  // Flows
  // -------------------------------------------------------------------------

  const renderFlowRow = (flow) => {
    const selected = flow.id === selectedFlowId;
    const off = Number(flow.step_count) - Number(flow.enabled_count);
    return (
      <div
        key={flow.id}
        className={`af-rq-item rfb-row${selected ? ' is-active' : ''}`}
        onClick={() => selectFlow(flow.id)}
      >
        <div className="af-rq-line is-tight">
          <button type="button" className="af-rq-open af-rq-name af-rq-clip" aria-current={selected ? 'true' : undefined} title={flow.name}>
            {flow.name}
          </button>
          <Button
            tier="icon"
            size="sm"
            className="af-rq-end"
            icon="bi-trash"
            aria-label={`Delete ${flow.name}`}
            title="Delete this flow"
            onClick={(e) => { e.stopPropagation(); deleteFlow(flow); }}
          />
        </div>
        <div className="af-rq-line af-rq-meta">
          <span>{countOf(flow.step_count, 'steps')}</span>
          {off > 0 && <span title="Steps that are turned off are not sent.">{off} turned off</span>}
        </div>
        <span
          className="af-rq-meta"
          title={flow.seeded_from_flow_id ? `Copied from the detected flow ${flow.seeded_from_flow_id}` : undefined}
        >
          {FLOW_SOURCES[flow.source] || 'Built by hand'}
        </span>
        <span className="af-rq-meta">Changed {formatAbsoluteTime(flow.updated_at, { empty: '' })}</span>
      </div>
    );
  };

  const renderFlowsColumn = () => (
    <section className="af-rq-pane is-side" aria-label="Flows">
      <div className="af-rq-head">
        <h3 className="af-rq-title">Flows</h3>
        <span className="af-rq-meta">{flows.length}</span>
        {flowsLoading && <Spin size={14} />}
        {!creating && (
          <Button tier="secondary" size="sm" className="af-rq-end" icon="bi-plus-lg" onClick={() => setCreating(true)}>
            New flow
          </Button>
        )}
      </div>

      {creating && (
        <div className="af-rq-section">
          <FormField label="Name">
            {(field) => (
              <input
                {...field}
                type="text"
                className="af-rq-field w-100"
                value={newFlowName}
                onChange={(e) => setNewFlowName(e.target.value)}
                placeholder="Checkout as another user"
              />
            )}
          </FormField>
          <Button tier="primary" size="sm" onClick={() => { setSeedName(newFlowName.trim()); setMode('seed'); }}>
            Copy a detected flow
          </Button>
          <div className="af-rq-line">
            <Button tier="secondary" size="sm" busy={busy === 'create'} busyLabel="Creating" onClick={createBlankFlow}>
              Start empty
            </Button>
            <Button tier="ghost" size="sm" onClick={() => { setCreating(false); setNewFlowName(''); }}>
              Cancel
            </Button>
          </div>
        </div>
      )}

      {pendingDeleteFlow && (
        <div className="af-rq-section">
          <InlineConfirm
            open
            tone="danger"
            title={`Delete "${pendingDeleteFlow.name}"?`}
            body={`This deletes the flow and its ${countOf(pendingDeleteFlow.step_count, 'steps')}. This cannot be undone.`}
            confirmLabel="Delete flow"
            pending={busy === 'delete-flow'}
            onCancel={() => setPendingDeleteFlow(null)}
            onConfirm={confirmDeleteFlow}
          />
        </div>
      )}

      {flowsError && <Callout tone="danger" compact className="m-3">{flowsError}</Callout>}

      <div className="af-rq-scroll">
        {flows.map(renderFlowRow)}
        {flows.length === 0 && flowsLoading && <LoadingState message="Loading flows" />}
        {flows.length === 0 && !flowsLoading && !flowsError && (
          <EmptyState
            icon="bi-diagram-3"
            title="No flows yet"
            body="Choose New flow and copy a detected flow. Its requests become steps that you can change."
            className="p-3"
          />
        )}
      </div>
    </section>
  );

  // -------------------------------------------------------------------------
  // Steps. The number is the order in which they are sent.
  // -------------------------------------------------------------------------

  const renderStepRow = (step) => {
    const selected = step.id === selectedStepId;
    const { method, target } = parseRequestLine(step.raw_request);
    const vars = variableModel.byStep.get(step.id);
    const rules = conditionModel.byStep.get(step.id);
    const loops = conditionModel.cyclesByStep.get(step.id) || EMPTY_RULES;
    const preview = previewByStep.get(step.id);
    const reads = (step.extractions || []).map((rule) => rule.name).filter(Boolean);
    const problems = rules ? rules.errors + rules.warnings : 0;
    return (
      <div
        key={step.id}
        className={`af-rq-item rfb-row${selected ? ' is-active' : ''}${step.enabled ? '' : ' is-hidden'}`}
        onClick={() => selectStep(step.id)}
        title={step.source_capture_id ? 'Copied from a recorded request.' : undefined}
      >
        <div className="af-rq-line is-tight">
          <span className="af-rq-meta">{step.step_order}</span>
          <input
            type="checkbox"
            className="form-check-input m-0 flex-shrink-0"
            aria-label={`Send step ${step.step_order}`}
            title={step.enabled
              ? 'This step is sent when the flow runs. Clear the box to skip it.'
              : 'Turned off. A run skips this step and reads no values from it.'}
            checked={!!step.enabled}
            disabled={busy === 'toggle'}
            onClick={(e) => e.stopPropagation()}
            onChange={() => toggleStep(step)}
          />
          <button
            type="button"
            className="af-rq-open af-rq-clip af-rq-mono"
            aria-current={selected ? 'true' : undefined}
            title={`${method} ${target}`}
          >
            <span className="af-rq-meta af-rq-mono">{method || '?'}</span> {target || '/'}
          </button>
          <span className="af-rq-end">
            {step.response_status
              ? <HttpStatusCode code={step.response_status} />
              : <span className="af-rq-meta">Not sent yet</span>}
          </span>
        </div>

        {step.name && step.name !== `${method} ${target}` && (
          <span className="af-rq-text af-rq-clip">{step.name}</span>
        )}

        {(reads.length > 0 || (rules && rules.rules.length > 0) || step.skipped) && (
          <div className="af-rq-line af-rq-meta">
            {reads.length > 0 && <span title="Values that this step reads from its response.">Reads {reads.join(', ')}</span>}
            {rules && rules.rules.length > 0 && (
              <span
                title={rules.rules
                  .map((rule, i) => `${i + 1}. ${describeCondition(rule, conditionModel.labelOf)}`)
                  .join('\n')}
              >
                {countOf(rules.rules.length, 'conditions')}
              </span>
            )}
            {step.skipped && <span>Skipped in the last run</span>}
          </div>
        )}

        {((preview && !preview.in_scope) || step.error || problems > 0 || loops.length > 0 || (vars && vars.broken > 0)) && (
          <div className="af-rq-line">
            {preview && !preview.in_scope && (
              <span title={preview.refusal || undefined}><StatusPill label="Not in scope" tone="warning" /></span>
            )}
            {vars && vars.broken > 0 && (
              <StatusPill label={`${countOf(vars.broken, 'values')} missing`} tone="warning" />
            )}
            {problems > 0 && (
              <StatusPill label="Check the conditions" tone={rules.errors > 0 ? 'danger' : 'warning'} />
            )}
            {loops.length > 0 && (
              <span title={loops.map((loop) => loop.text).join('\n')}><StatusPill label="In a loop" tone="warning" /></span>
            )}
            {step.error && <span title={step.error}><StatusPill label="Failed" tone="danger" /></span>}
          </div>
        )}
      </div>
    );
  };

  const renderStepsColumn = () => (
    <section className="af-rq-pane is-side" aria-label="Steps">
      <div className="af-rq-head">
        <h3 className="af-rq-title">Steps</h3>
        {selectedFlowId && <span className="af-rq-meta">{steps.length}</span>}
        {detailLoading && <Spin size={14} />}
      </div>

      {!selectedFlowId ? (
        <EmptyState icon="bi-list-ol" title="No flow selected" body="Pick a flow on the left, or make a new one." className="p-3" />
      ) : (
        <>
          <div className="af-rq-section">
            <FormField label="Base URL" hint="Where a step without a Host header is sent.">
              {(field) => (
                <div className="af-rq-line is-tight">
                  <input
                    {...field}
                    type="text"
                    className="af-rq-field is-mono is-grow"
                    value={baseUrl}
                    onChange={(e) => setBaseUrl(e.target.value)}
                    placeholder="https://app.example.com"
                    spellCheck={false}
                  />
                  <Button
                    tier="secondary"
                    size="sm"
                    disabled={baseUrl === loadedBaseUrl}
                    busy={busy === 'base-url'}
                    busyLabel="Saving"
                    onClick={saveBaseUrl}
                  >
                    Save
                  </Button>
                </div>
              )}
            </FormField>
            <div className="af-rq-line">
              <Button
                tier="secondary"
                size="sm"
                icon="bi-plus-lg"
                disabled={busy === 'add-step'}
                onClick={() => setMode('capture')}
                title="Pick a recorded request and copy it as a new step."
              >
                Recorded request
              </Button>
              <Button
                tier="secondary"
                size="sm"
                icon="bi-plus-lg"
                disabled={busy === 'add-step'}
                onClick={addBlankStep}
                title="Add a GET request to the base URL and write it yourself."
              >
                Empty step
              </Button>
            </div>
          </div>

          {pendingDeleteStep && (
            <div className="af-rq-section">
              <InlineConfirm
                open
                tone="danger"
                title={`Delete step ${pendingDeleteStep.step_order}?`}
                body={`This deletes ${pendingDeleteStep.name || 'this step'} from the flow. This cannot be undone.`}
                confirmLabel="Delete step"
                pending={busy === 'delete-step'}
                onCancel={() => setPendingDeleteStep(null)}
                onConfirm={confirmDeleteStep}
              />
            </div>
          )}

          <div className="af-rq-scroll">
            {steps.map(renderStepRow)}
            {steps.length === 0 && detailLoading && <LoadingState message="Loading the steps" />}
            {steps.length === 0 && !detailLoading && (
              <EmptyState icon="bi-list-ol" title="No steps yet" body="Add a recorded request, or an empty step to write yourself." className="p-3" />
            )}
          </div>

          <div className="af-rq-foot">
            <Button
              tier="icon"
              size="sm"
              icon="bi-arrow-up"
              aria-label="Move this step up"
              title="Send this step one place earlier"
              disabled={!selectedStep || selectedStep.step_order <= 1 || busy === 'move'}
              onClick={() => selectedStep && moveStep(selectedStep, -1)}
            />
            <Button
              tier="icon"
              size="sm"
              icon="bi-arrow-down"
              aria-label="Move this step down"
              title="Send this step one place later"
              disabled={!selectedStep || selectedStep.step_order >= steps.length || busy === 'move'}
              onClick={() => selectedStep && moveStep(selectedStep, 1)}
            />
            <Button
              tier="icon"
              size="sm"
              icon="bi-files"
              aria-label="Copy this step"
              title="Copy this step to the end of the flow"
              disabled={!selectedStep || busy === 'duplicate'}
              onClick={() => selectedStep && duplicateStep(selectedStep)}
            />
            <Button
              tier="icon"
              size="sm"
              className="af-rq-end"
              icon="bi-trash"
              aria-label="Delete this step"
              title="Delete this step"
              disabled={!selectedStep || busy === 'delete-step'}
              onClick={() => selectedStep && deleteStep(selectedStep)}
            />
          </div>
        </>
      )}
    </section>
  );

  // -------------------------------------------------------------------------
  // Values. A step can read a value from its response, and a later step can use it.
  // -------------------------------------------------------------------------

  const renderVariablesBody = () => {
    const vars = selectedStepId ? variableModel.byStep.get(selectedStepId) : null;
    const refs = (vars && vars.refs) || [];
    const available = (vars && vars.available) || [];
    return (
      <>
        <div className="af-rq-section">
          <h4 className="af-rq-title">Used in this request</h4>
          {refs.length === 0 && (
            <p className="af-rq-meta">
              No values. To use one, put {'{{af:NAME}}'} where it belongs in the request.
            </p>
          )}
          {refs.map((ref) => (
            <div key={ref.name} className="af-rq-line">
              <code className="af-tag">{`{{af:${ref.name}}}`}</code>
              {ref.state !== 'ok' && ref.state !== 'optional' && <StatusPill label="Missing" tone="warning" />}
              <span className="af-rq-meta">
                {ref.state === 'ok'
                  ? `From step ${ref.provider.order}${ref.provider.stepName ? ` (${ref.provider.stepName})` : ''}`
                  : referenceProblem(ref)}
              </span>
            </div>
          ))}
          {available.length > 0 && (
            <div className="af-rq-line">
              <span className="af-rq-meta">Click to insert:</span>
              {available.map((entry) => (
                <button
                  key={entry.name}
                  type="button"
                  className="af-tag af-rq-insert"
                  title={`Read by step ${entry.order}${entry.optional ? '. It can be missing' : ''}. Click to put it at the cursor.`}
                  onClick={() => insertPlaceholder(entry.name)}
                >
                  {entry.name}
                </button>
              ))}
            </div>
          )}
        </div>

        <div className="af-rq-section">
          <div className="af-rq-line">
            <h4 className="af-rq-title">Read from the response</h4>
            <Button tier="secondary" size="sm" className="af-rq-end" icon="bi-plus-lg" disabled={!selectedStep} onClick={addExtraction}>
              Add value
            </Button>
          </div>
          {extractions.length === 0 && (
            <p className="af-rq-meta">
              Nothing yet. Add a value, for example a token, and later steps can use it.
            </p>
          )}
          {extractions.map((rule, index) => (
            <div key={index} className="af-rq-rule">
              <div className="af-rq-line">
                <input
                  type="text"
                  className="af-rq-field is-mono is-grow"
                  aria-label="Name of the value"
                  value={rule.name || ''}
                  onChange={(e) => updateExtraction(index, { name: e.target.value })}
                  placeholder="csrf_token"
                  spellCheck={false}
                  title="Later steps use it as {{af:NAME}}. Letters, digits and underscores."
                />
                <select
                  className="af-filter-select"
                  aria-label="Where to read it"
                  value={rule.source || 'body'}
                  onChange={(e) => updateExtraction(index, { source: e.target.value })}
                >
                  {EXTRACTION_SOURCES.map((source) => <option key={source.value} value={source.value}>{source.label}</option>)}
                </select>
                {(rule.source === 'header' || rule.source === 'cookie') && (
                  <input
                    type="text"
                    className="af-rq-field is-mono is-grow"
                    aria-label={rule.source === 'cookie' ? 'Cookie name' : 'Header name'}
                    value={rule.source_key || ''}
                    onChange={(e) => updateExtraction(index, { source_key: e.target.value })}
                    placeholder={rule.source === 'cookie' ? 'Cookie name' : 'Header name'}
                    spellCheck={false}
                  />
                )}
                <select
                  className="af-filter-select"
                  aria-label="Decoding"
                  value={rule.decode_as || 'none'}
                  onChange={(e) => updateExtraction(index, { decode_as: e.target.value })}
                  title="Decode the value before it is used. HTML decoding can break a value that looks like a URL."
                >
                  {EXTRACTION_DECODINGS.map((decoding) => (
                    <option key={decoding.value} value={decoding.value}>{decoding.label}</option>
                  ))}
                </select>
                <Button
                  tier="icon"
                  size="sm"
                  icon="bi-x-lg"
                  aria-label="Remove this value"
                  title="Remove this value"
                  onClick={() => removeExtraction(index)}
                />
              </div>
              <input
                type="text"
                className="af-rq-field is-mono"
                aria-label="Regular expression"
                value={rule.pattern || ''}
                onChange={(e) => updateExtraction(index, { pattern: e.target.value })}
                placeholder={'name="csrf" value="([^"]+)"'}
                spellCheck={false}
                title="A regular expression (RE2). The first group in parentheses is the value. A header or a cookie does not need one."
              />
              <label className="af-rq-option" htmlFor={`rfb-optional-${index}`}>
                <input
                  type="checkbox"
                  className="form-check-input"
                  id={`rfb-optional-${index}`}
                  checked={!!rule.optional}
                  onChange={(e) => updateExtraction(index, { optional: e.target.checked })}
                />
                <span>Can be missing</span>
              </label>
            </div>
          ))}
        </div>
      </>
    );
  };

  // -------------------------------------------------------------------------
  // Conditions. They are checked from top to bottom, and the first match decides. "Otherwise" always
  // matches, so it is always the last one.
  // -------------------------------------------------------------------------

  const renderConditionRule = (rule, index) => {
    const issues = (stepConditions && stepConditions.byIndex.get(index)) || EMPTY_RULES;
    const isCatchAll = !!rule.otherwise;
    const spec = opSpec(rule.op);
    const needsValue = !spec || spec.needsValue;
    // A condition that can never match is dimmed. Its message says which one above it is in the way.
    const dead = issues.some((issue) => issue.kind === 'unreachable');
    const lastBeforeOtherwise = catchAllIndex >= 0 && index === catchAllIndex - 1;
    return (
      <div key={index} className={`af-rq-rule${dead ? ' is-hidden' : ''}`}>
        <div className="af-rq-line">
          <span className="af-rq-meta">{index + 1}</span>
          {isCatchAll ? (
            <>
              <span className="af-rq-label" title="Matches when no condition above it did.">Otherwise</span>
              {index !== conditions.length - 1 && (
                <Button tier="secondary" size="sm" onClick={moveCatchAllLast}>Move to the end</Button>
              )}
            </>
          ) : (
            <>
              <span className="af-rq-label">If</span>
              <select
                className="af-filter-select"
                aria-label="What to check"
                value={rule.field || 'status'}
                onChange={(e) => changeConditionField(index, e.target.value)}
                title={fieldSpec(rule.field).hint}
              >
                {CONDITION_FIELDS.map((field) => <option key={field.value} value={field.value}>{field.label}</option>)}
              </select>
              {rule.field === 'header' && (
                <input
                  type="text"
                  className="af-rq-field is-mono is-grow"
                  aria-label="Header name"
                  value={rule.key || ''}
                  onChange={(e) => updateCondition(index, { key: e.target.value })}
                  placeholder="Location"
                  spellCheck={false}
                />
              )}
              {rule.field === 'raw' ? (
                <input
                  type="text"
                  className="af-rq-field is-mono is-grow"
                  aria-label="Expression"
                  value={rule.expr || ''}
                  onChange={(e) => updateCondition(index, { expr: e.target.value })}
                  placeholder="step.Login.header.Location ~ /dashboard"
                  spellCheck={false}
                  title={'One test, for what the lists cannot say. For a second test, add a second condition.\n\n'
                    + 'Fields: status, body, size, time_ms, header.<name>. For an earlier step, write '
                    + 'step.<name or id>.<field>, and put a name with spaces in quotes: step."GET /login".status\n'
                    + 'Operators: == != > < >= <= compare, ~ and !~ look for a text, =~ is a regular expression (RE2).'}
                />
              ) : (
                <>
                  <select
                    className="af-filter-select"
                    aria-label="How to compare"
                    value={rule.op || ''}
                    onChange={(e) => updateCondition(index, { op: e.target.value })}
                    title={rule.field === 'header'
                      ? 'A header that was not sent matches nothing, not even "is not". Check that it is present, '
                        + 'and handle the missing header with Otherwise.'
                      : undefined}
                  >
                    {opsForField(rule.field).map((op) => <option key={op.value} value={op.value}>{op.label}</option>)}
                  </select>
                  {needsValue && (
                    <input
                      type="text"
                      className="af-rq-field is-mono af-rq-value"
                      aria-label="Value"
                      value={rule.value == null ? '' : rule.value}
                      onChange={(e) => updateCondition(index, { value: e.target.value })}
                      placeholder={VALUE_EXAMPLES[rule.field] || 'text'}
                      spellCheck={false}
                    />
                  )}
                </>
              )}
            </>
          )}

          <span className="af-rq-label">then</span>
          <select
            className="af-filter-select"
            aria-label="What the run does"
            value={rule.action || 'continue'}
            onChange={(e) => updateCondition(index, { action: e.target.value })}
          >
            {CONDITION_ACTIONS.map((entry) => <option key={entry.value} value={entry.value}>{entry.label}</option>)}
          </select>

          {/* A list and not a text field, so a condition can only name a step that exists. */}
          {rule.action === 'goto' && (
            <select
              className="af-filter-select af-rq-pick"
              aria-label="Step to go to"
              value={rule.goto_step_id || ''}
              onChange={(e) => updateCondition(index, { goto_step_id: e.target.value })}
            >
              <option value="">Pick a step</option>
              {steps.map((step) => <option key={step.id} value={step.id}>{stepLabel(step)}</option>)}
            </select>
          )}
          {(rule.action === 'fail' || rule.action === 'stop') && (
            <input
              type="text"
              className="af-rq-field is-grow"
              aria-label="Reason"
              value={rule.message || ''}
              onChange={(e) => updateCondition(index, { message: e.target.value })}
              placeholder="Reason, for example: login refused"
              title="The run shows this reason when it ends here."
            />
          )}
          {rule.action === 'retry' && (
            <span className="af-rq-meta">
              At most {countOf(limits.max_retries, 'times')}, {formatWait(limits.retry_delay_ms)} apart
            </span>
          )}

          <span className="af-rq-line is-tight af-rq-end">
            <Button
              tier="icon"
              size="sm"
              icon="bi-arrow-up"
              aria-label={`Move condition ${index + 1} up`}
              title="Check this condition earlier"
              disabled={isCatchAll || index === 0}
              onClick={() => moveCondition(index, -1)}
            />
            <Button
              tier="icon"
              size="sm"
              icon="bi-arrow-down"
              aria-label={`Move condition ${index + 1} down`}
              title={lastBeforeOtherwise ? 'Otherwise always stays last' : 'Check this condition later'}
              disabled={isCatchAll || index === conditions.length - 1 || lastBeforeOtherwise}
              onClick={() => moveCondition(index, 1)}
            />
            <Button
              tier="icon"
              size="sm"
              icon="bi-x-lg"
              aria-label={`Remove condition ${index + 1}`}
              title="Remove this condition"
              onClick={() => removeCondition(index)}
            />
          </span>
        </div>
        {issues.map((issue) => (
          <p key={issue.text} className={issue.level === 'error' ? 'af-rq-error' : 'af-rq-warn'}>{issue.text}</p>
        ))}
      </div>
    );
  };

  const renderConditionsBody = () => (
    <div className="af-rq-section">
      <p className="af-rq-meta">
        Checked from top to bottom. The first match decides. Without a match, the run goes on with the next step.
      </p>
      {selectedStep && stepCycles.length > 0 && (
        <Callout tone="warning" compact title="This step is in a loop.">
          {stepCycles.map((cycle) => cycle.text).join('. ')}. A run repeats it until it reaches one of its limits,
          and then the steps after it are not sent. To send one step again, use &quot;retry this step&quot;.
        </Callout>
      )}
      {conditions.map(renderConditionRule)}
      {selectedStep && (
        <div className="af-rq-line">
          <Button tier="secondary" size="sm" icon="bi-plus-lg" onClick={addCondition}>Add condition</Button>
          <Button
            tier="secondary"
            size="sm"
            icon="bi-plus-lg"
            disabled={catchAllIndex >= 0}
            onClick={addCatchAll}
            title={catchAllIndex >= 0
              ? 'This step already has an Otherwise.'
              : 'What the run does when no condition above matched. It stays at the end.'}
          >
            Add otherwise
          </Button>
        </div>
      )}
    </div>
  );

  const renderStepPanels = () => {
    const vars = selectedStepId ? variableModel.byStep.get(selectedStepId) : null;
    const missing = (vars && vars.broken) || 0;
    const issues = ((stepConditions && stepConditions.issues.length) || 0) + stepCycles.length;
    const mark = (count) => (count > 0
      ? <i className="bi bi-exclamation-triangle af-rq-warn ms-1" role="img" aria-label="Needs your attention" />
      : null);
    return (
      <div className="af-rq-lower">
        <Tabs
          ariaLabel="Step"
          idPrefix="rfb-step"
          active={stepPanel}
          onChange={setStepPanel}
          tabs={[
            { id: 'variables', label: <>Values{mark(missing)}</>, count: extractions.length || null },
            { id: 'conditions', label: <>Conditions{mark(issues)}</>, count: conditions.length || null },
          ]}
        />
        <div
          className="af-rq-scroll"
          role="tabpanel"
          id={`rfb-step-panel-${stepPanel}`}
          aria-labelledby={`rfb-step-tab-${stepPanel}`}
        >
          {stepPanel === 'conditions' ? renderConditionsBody() : renderVariablesBody()}
        </div>
      </div>
    );
  };

  // -------------------------------------------------------------------------
  // The selected step: its request on the left, what came back on the right.
  // -------------------------------------------------------------------------

  const renderRequestColumn = () => {
    const preview = selectedStepId ? previewByStep.get(selectedStepId) : null;
    return (
      <section className="af-rq-pane" aria-label="Request">
        <div className="af-rq-head">
          <h3 className="af-rq-title">Request</h3>
          {dirty && <span className="af-tag">Not saved</span>}
          {selectedStep && (
            <input
              type="text"
              className="af-rq-field is-grow"
              aria-label="Name of this step"
              value={stepName}
              onChange={(e) => setStepName(e.target.value)}
              placeholder="Name of this step"
            />
          )}
        </div>

        {preview && preview.refusal && <p className="af-rq-note af-rq-warn">{asSentence(preview.refusal)}</p>}

        {selectedStep ? (
          <>
            <div className="af-rq-code">
              <textarea
                ref={editorRef}
                className="af-rq-editor is-plain"
                aria-label="Request"
                value={buffer}
                onChange={handleBufferChange}
                wrap="off"
                spellCheck={false}
                autoComplete="off"
                autoCorrect="off"
                autoCapitalize="off"
              />
            </div>
            {renderStepPanels()}
            <div className="af-rq-foot">
              <Button
                tier={dirty && !conditionBlocker ? 'primary' : 'secondary'}
                size="sm"
                disabled={!dirty || !!conditionBlocker}
                busy={busy === 'save-step'}
                busyLabel="Saving"
                onClick={saveStep}
                title={conditionBlocker || 'Save the request, the values and the conditions of this step.'}
              >
                Save step
              </Button>
              <Button
                tier="secondary"
                size="sm"
                icon="bi-send"
                disabled={!selectedStep.enabled || dirty}
                busy={busy === 'replay-step'}
                busyLabel="Sending"
                onClick={() => replayStep(selectedStep)}
                title={!selectedStep.enabled
                  ? 'This step is turned off.'
                  : dirty
                    ? 'Save the step first.'
                    : 'Send only this step. Cookies and values come from the last answers of the earlier steps. Conditions are not checked.'}
              >
                Send step
              </Button>
              <RequestOptions>
                <label className="af-rq-option" htmlFor="rfb-raw-mode">
                  <input
                    type="checkbox"
                    className="form-check-input"
                    id="rfb-raw-mode"
                    checked={rawMode}
                    onChange={(e) => setRawMode(e.target.checked)}
                  />
                  <span>Raw mode</span>
                  <span className="af-rq-meta">
                    Saves exactly what you typed and does not correct Content-Length or other headers. Use it for
                    request smuggling tests.
                  </span>
                </label>
                <div className="af-rq-option">
                  <label className="af-rq-option-name" htmlFor="rfb-eol">Line endings</label>
                  <select id="rfb-eol" className="af-filter-select" value={eol} onChange={(e) => changeEol(e.target.value)}>
                    <option value="CRLF">\r\n (CRLF)</option>
                    <option value="LF">\n (LF)</option>
                  </select>
                  <span className="af-rq-meta">Rewrites every line break in the request, also in the body.</span>
                </div>
              </RequestOptions>
              <span className="af-rq-meta af-rq-end">{countOf(byteLength(buffer), 'bytes')}</span>
            </div>
            {conditionBlocker && (
              <p className="af-rq-note af-rq-error">
                This step cannot be saved yet. {conditionBlocker}{' '}
                <Button tier="link" size="sm" onClick={() => setStepPanel('conditions')}>Show the condition</Button>
              </p>
            )}
          </>
        ) : (
          <EmptyState icon="bi-pencil-square" title="No step selected" body="Pick a step to read and change its request." className="py-5" />
        )}
      </section>
    );
  };

  const renderStepResponse = () => {
    if (!selectedStep) {
      return <EmptyState icon="bi-reply" title="No step selected" body="Pick a step to see its last response." className="py-5" />;
    }
    const responseText = renderRawResponse(selectedStep);
    const filled = Array.isArray(selectedStep.substituted) ? selectedStep.substituted : EMPTY_RULES;
    const read = Array.isArray(selectedStep.captured) ? selectedStep.captured : EMPTY_RULES;
    return (
      <>
        {selectedStep.error && <Callout tone="danger" compact className="m-3">{asSentence(selectedStep.error)}</Callout>}
        {/* Only known after a run in this window, because the values are not stored. A value is printed
            in full: it is often a token, and a shortened one would be a wrong one. */}
        {(filled.length > 0 || read.length > 0) && (
          <div className="af-rq-section">
            {filled.length > 0 && <p className="af-rq-meta">Filled in: {filled.join(', ')}</p>}
            {read.map((outcome) => (
              <p key={outcome.name} className={outcome.matched ? 'af-rq-meta' : 'af-rq-warn'}>
                {outcome.name}:{' '}
                {outcome.matched
                  ? <span className="af-rq-mono af-rq-strong text-break">{outcome.value || 'read'}</span>
                  : (outcome.problem || 'nothing matched')}
              </p>
            ))}
          </div>
        )}
        {responseText
          ? <pre className="af-rq-plain">{responseText}</pre>
          : !selectedStep.error && (
            <EmptyState icon="bi-reply" title="Not sent yet" body="Send this step or run the flow to see the response." className="py-5" />
          )}
      </>
    );
  };

  const renderResponseColumn = () => {
    const tab = flowRun ? answerTab : 'response';
    return (
      <section className="af-rq-pane" aria-label="Response">
        <div className="af-rq-head">
          {flowRun ? (
            <SegmentedControl
              size="sm"
              ariaLabel="Response or last run"
              options={[{ value: 'response', label: 'Response' }, { value: 'run', label: 'Last run' }]}
              value={tab}
              onChange={setAnswerTab}
            />
          ) : (
            <h3 className="af-rq-title">Response</h3>
          )}
          {tab === 'response' && selectedStep && (
            <span className="af-rq-line is-tight af-rq-end">
              {selectedStep.response_time_ms != null && selectedStep.response_status > 0 && (
                <span className="af-rq-meta">{Math.round(selectedStep.response_time_ms).toLocaleString()} ms</span>
              )}
              {selectedStep.response_status > 0 && <HttpStatusCode code={selectedStep.response_status} />}
            </span>
          )}
        </div>
        <div className={tab === 'run' ? 'af-rq-scroll' : 'af-rq-code'}>
          {tab === 'run'
            ? <BuiltFlowRunMap run={flowRun} steps={steps} selectedStepId={selectedStepId} onSelect={selectStep} />
            : renderStepResponse()}
        </div>
      </section>
    );
  };

  // -------------------------------------------------------------------------
  // Pickers. Both replace the panes until something is picked.
  // -------------------------------------------------------------------------

  const renderPickerHead = (title, text) => (
    <div className="af-rq-bar">
      <Button tier="ghost" size="sm" icon="bi-arrow-left" onClick={() => setMode('build')}>Back</Button>
      <h3 className="af-rq-title">{title}</h3>
      <span className="af-rq-meta">{text}</span>
    </div>
  );

  const renderDetectedRow = (flow) => {
    const selected = flow.id === seedFlowId;
    const facts = [
      flow.host,
      countOf(flow.request_count, 'requests'),
      Number(flow.hidden_count) > 0 && `${flow.hidden_count} hidden`,
      ...Object.entries(flow.status_summary || {})
        .filter(([, count]) => Number(count) > 0)
        .sort((a, b) => a[0].localeCompare(b[0]))
        .map(([key, count]) => `${key} ${count}`),
      formatAbsoluteTime(flow.started_at, { empty: '' }),
    ].filter(Boolean);
    return (
      <button
        key={flow.id}
        type="button"
        className={`af-rq-item rfb-row${selected ? ' is-active' : ''}`}
        aria-pressed={selected}
        onClick={() => setSeedFlowId(flow.id)}
      >
        <span className={`af-rq-clip ${givenFlowName(flow) ? 'af-rq-name' : 'af-rq-mono'}`}>{flowTitle(flow)}</span>
        <span className="af-rq-line af-rq-meta">{facts.map((fact) => <span key={fact}>{fact}</span>)}</span>
      </button>
    );
  };

  const renderSeedPicker = () => (
    <>
      {renderPickerHead('Copy a detected flow', 'Its requests become steps that you can change. Nothing is sent.')}
      <div className="af-rq-panes af-rq-panes--pick">
        <section className="af-rq-pane is-side" aria-label="Detected flows">
          <div className="af-rq-top">
            <FilterBar
              preset="query"
              placeholder="method = POST AND status >= 400"
              queryLanguage={{ value: detectedQuery, onChange: setDetectedQuery, error: detectedError, presets: [] }}
              extraActions={detectedLoading && <Spin size={14} />}
            />
          </div>
          <div className="af-rq-scroll">
            {detectedFlows.map(renderDetectedRow)}
            {detectedFlows.length === 0 && detectedLoading && <LoadingState message="Loading flows" />}
            {detectedFlows.length === 0 && !detectedLoading && !detectedError && (
              <EmptyState
                icon="bi-diagram-3"
                title={detectedQuery.trim() ? 'No flow matches' : 'No detected flows'}
                body={detectedQuery.trim()
                  ? 'A flow is listed when one of its requests matches the query.'
                  : 'Flows come from recorded requests. Run a manual crawl on this target first.'}
                className="py-5"
              />
            )}
          </div>
        </section>
        <section className="af-rq-pane is-side" aria-label="New flow">
          <div className="af-rq-head"><h3 className="af-rq-title">New flow</h3></div>
          <div className="af-rq-section">
            <FormField label="Name" hint="Leave it empty to use the name of the detected flow.">
              {(field) => (
                <input {...field} type="text" className="af-rq-field w-100" value={seedName} onChange={(e) => setSeedName(e.target.value)} />
              )}
            </FormField>
            <label className="af-rq-option" htmlFor="rfb-include-all">
              <input
                type="checkbox"
                className="form-check-input"
                id="rfb-include-all"
                checked={seedIncludeAll}
                onChange={(e) => setSeedIncludeAll(e.target.checked)}
              />
              <span>Include page resources</span>
              <span className="af-rq-meta">Also copies images, stylesheets and fonts. Most tests do not need them.</span>
            </label>
            <Button tier="primary" disabled={!seedFlowId} busy={busy === 'seed'} busyLabel="Copying" onClick={seedFromDetectedFlow}>
              Copy this flow
            </Button>
            {actionError && <Callout tone="danger" compact>{asSentence(actionError)}</Callout>}
          </div>
        </section>
      </div>
    </>
  );

  const renderCaptureRow = (capture) => {
    const status = capture.status_code != null ? capture.status_code : capture.status;
    return (
      <button
        key={capture.id}
        type="button"
        className="af-rq-item rfb-row"
        disabled={busy === 'add-step'}
        onClick={() => addStepFromCapture(capture.id)}
        title={capture.url}
      >
        <span className="af-rq-line is-tight">
          <span className="af-rq-method">{(capture.method || 'GET').toUpperCase()}</span>
          <span className="af-rq-mono af-rq-clip">{capture.url}</span>
          <span className="af-rq-end">
            {Number(status) > 0 ? <HttpStatusCode code={status} /> : <span className="af-rq-meta">No status</span>}
          </span>
        </span>
      </button>
    );
  };

  const renderCapturePicker = () => (
    <>
      {renderPickerHead('Add a recorded request', 'Pick a request. It is copied to the end of the flow, as it was recorded.')}
      <div className="af-rq-top">
        <FilterBar
          preset="query"
          placeholder="path ^= /api AND method = POST"
          queryLanguage={{ value: captureQuery, onChange: setCaptureQuery, error: capturesError, presets: [] }}
          extraActions={(capturesLoading || busy === 'add-step') && <Spin size={14} />}
        />
      </div>
      {/* The window goes back to the steps only after the step was added, so an error has to show here. */}
      {actionError && <Callout tone="danger" compact className="m-3">{asSentence(actionError)}</Callout>}
      <div className="af-rq-scroll">
        {captures.map(renderCaptureRow)}
        {captures.length === 0 && capturesLoading && <LoadingState message="Loading requests" />}
        {captures.length === 0 && !capturesLoading && !capturesError && (
          <EmptyState
            title={captureQuery.trim() ? 'No request matches' : 'No recorded requests'}
            body={captureQuery.trim() ? 'Change the query to see more.' : 'Run a manual crawl on this target first.'}
            className="py-5"
          />
        )}
      </div>
    </>
  );

  // -------------------------------------------------------------------------
  // The run bar, and what a dry run or a run has to say
  // -------------------------------------------------------------------------

  const renderNotes = () => {
    const refused = dryRun && Array.isArray(dryRun.steps) ? dryRun.steps.filter((row) => row.refusal) : EMPTY_RULES;
    const notes = [
      detailError && <Callout key="detail" tone="danger" compact>{asSentence(detailError)}</Callout>,
      actionError && (
        <Callout key="action" tone="danger" compact action={{ label: 'Close', onClick: () => setActionError('') }}>
          {asSentence(actionError)}
        </Callout>
      ),
      notice && <Callout key="notice" tone="info" compact onDismiss={() => setNotice('')}>{notice}</Callout>,
      dryRun && (
        <Callout
          key="dry"
          tone="info"
          compact
          title="Dry run."
          onDismiss={() => setDryRun(null)}
          details={refused.length > 0
            ? refused.map((row) => <div key={row.step_id}>Step {row.step_order}: {asSentence(row.refusal)}</div>)
            : null}
          detailsLabel="Show what is skipped"
          hideDetailsLabel="Hide what is skipped"
        >
          {countOf(dryRun.request_count, 'requests')} would be sent
          {Array.isArray(dryRun.hosts) && dryRun.hosts.length > 0 && ` to ${dryRun.hosts.join(', ')}`}
          , {dryRun.skipped_count} skipped. {dryRun.branch_note}{' '}
          {Array.isArray(dryRun.cycle_warnings) && dryRun.cycle_warnings.join(' ')}
        </Callout>
      ),
      lastRun && lastRun.refused_hosts.length > 0 && (
        <Callout key="refused" tone="warning" compact>
          Not sent, because these hosts are not in scope: {lastRun.refused_hosts.join(', ')}. Allow them in the results of
          Manual crawling, under Hosts, if your program covers them.
        </Callout>
      ),
      variableModel.brokenSteps > 0 && (
        <Callout key="values" tone="warning" compact>
          {countOf(variableModel.brokenSteps, 'steps')} will not be sent, because no earlier step reads a value
          that {variableModel.brokenSteps === 1 ? 'it needs' : 'they need'}.
        </Callout>
      ),
      conditionModel.errorSteps > 0 && (
        <Callout key="conditions" tone="danger" compact>
          {countOf(conditionModel.errorSteps, 'steps')} with an unfinished condition. Choose the step to go to, or
          enter the value to compare with.
        </Callout>
      ),
      conditionModel.cycles.length > 0 && (
        <Callout key="loops" tone="warning" compact>
          This flow can repeat itself: {conditionModel.cycles[0].text}
          {conditionModel.cycles.length > 1 && `, and ${countOf(conditionModel.cycles.length - 1, 'more loops')}`}.
          A run stops when it reaches one of its limits.
        </Callout>
      ),
    ].filter(Boolean);
    return notes.length > 0 ? <div className="af-rq-section is-side af-rq-notes">{notes}</div> : null;
  };

  const renderRunBar = () => {
    if (!selectedFlowId) return null;
    return (
      <div className="af-rq-bar">
        <Button
          tier="primary"
          size="sm"
          icon="bi-play-fill"
          disabled={steps.length === 0 || sendSummary.willSend === 0}
          busy={busy === 'replay-flow'}
          busyLabel="Running"
          onClick={replayFlow}
        >
          Run flow
        </Button>
        <Button
          tier="secondary"
          size="sm"
          disabled={steps.length === 0}
          busy={busy === 'preview'}
          busyLabel="Checking"
          onClick={previewFlow}
          title="Shows what a run would send. Nothing is sent."
        >
          Dry run
        </Button>
        <span className="af-rq-text">
          Sends {sendSummary.willSend} of {countOf(steps.length, 'steps')}
          {sendSummary.hosts.length > 0 && ` to ${sendSummary.hosts.join(', ')}`}
        </span>
        <span
          className="af-rq-meta af-rq-end"
          title={'These limits protect the target from a flow that repeats itself. A step that runs three times '
            + `counts three times. They cannot be turned off.${
              detail && detail.scope_boundary ? `\n\nIn scope: ${detail.scope_boundary}` : ''}`}
        >
          A run stops after {countOf(limits.max_executed_steps, 'steps')}, or when one step ran{' '}
          {countOf(limits.max_per_step, 'times')}
        </span>
      </div>
    );
  };

  const renderBuild = () => {
    if (!targetId) {
      return (
        <EmptyState title="No target selected" body="Pick a scope target first. Its flows are then listed here." className="py-5" />
      );
    }
    return (
      <>
        {renderRunBar()}
        {renderNotes()}
        <div className="af-rq-panes af-rq-panes--builder">
          {renderFlowsColumn()}
          {renderStepsColumn()}
          {renderRequestColumn()}
          {renderResponseColumn()}
        </div>
      </>
    );
  };

  const builderLead = [
    activeTarget?.scope_target || '',
    mode === 'build' && detail && detail.flow ? detail.flow.name : '',
  ]
    .filter(Boolean)
    .join(' / ');

  return (
    <AppModal
      show={show}
      onHide={handleClose}
      size="full"
      surface="workspace"
      bodyFlush
      title="Request flow builder"
      lead={builderLead}
      dirty={dirty}
      dirtySubject="this flow step"
      onSave={async () => {
        if (!selectedStep || conditionBlocker) return false;
        await saveStep();
        return true;
      }}
    >
      <div className="af-rq">
        {mode === 'seed' ? renderSeedPicker() : mode === 'capture' ? renderCapturePicker() : renderBuild()}
      </div>
    </AppModal>
  );
};

export default RequestFlowBuilderModal;
