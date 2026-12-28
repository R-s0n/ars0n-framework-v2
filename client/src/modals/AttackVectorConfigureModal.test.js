import { render, screen, waitFor, fireEvent, within } from '@testing-library/react';
import AttackVectorConfigureModal, {
  assertSelectionShape, domainOf, groupByDomain, problemsByField, riskChoicesFor,
  renewalProofAction, renewalProofSentence, withDefaultDepth,
} from './AttackVectorConfigureModal';

// These render for real, in jsdom. Two modals added to this app before compiled cleanly and threw
// on mount, and one of them white-screened the whole URL workflow.
//
// The fixtures below are shaped from the LIVE responses: GET /triage/{id}/settings measured on
// 0a11ce00-e8ca-41ac-9da3-000000000001, and GET /{category}/{id}/{tool}/selection, whose handler
// (GetVectorSelection) is the one the endpoint tab reads. Every count in the selection fixture is
// different from every other, because a fixture where selected equals eligible would let a screen
// that renders one number twice pass.

const TARGET = { id: 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa' };

const jsonResponse = (body, ok = true, status = 200) => Promise.resolve({
  ok, status, json: () => Promise.resolve(body),
});

const SELECTION = {
  tool: 'triage-investigate',
  total: 5,
  selected: 4,
  eligible: 2,
  selected_but_unreachable: 2,
  scan_will_run: '2 of 5 vectors',
  reachable: ['query', 'body'],
  unreachable: ['fragment'],
  vectors: [
    { vector_id: 'v1', method: 'GET', url: 'https://beta.example.test/a?q=1', insertion_point: 'query', parameters: 'q', selected: true, eligible: true, deselected_by_operator: false },
    { vector_id: 'v2', method: 'GET', url: 'https://beta.example.test/b?s=1', insertion_point: 'query', parameters: 's', selected: false, eligible: false, deselected_by_operator: true, reason: 'Deselected for this run.' },
    { vector_id: 'v3', method: 'POST', url: 'https://alpha.example.test/c', insertion_point: 'body', parameters: 'id', selected: true, eligible: true, deselected_by_operator: false },
    { vector_id: 'v4', method: 'GET', url: 'https://alpha.example.test/d', insertion_point: 'fragment', parameters: '', selected: true, eligible: false, deselected_by_operator: false, reason: 'No HTTP probe reaches the fragment.' },
    { vector_id: 'v5', method: 'GET', url: 'https://alpha.example.test/e', insertion_point: 'header', parameters: 'X-Probe', selected: true, eligible: false, deselected_by_operator: false, reason: 'Not reached at this depth.' },
  ],
  note: 'Selection is stored sparsely: only the vectors you switch OFF are recorded.',
};

// Two classes only, and one of them is a name no hardcoded list in this app has ever contained.
// A form built from a list in the client would render neither.
const VOCABULARY = {
  classes: [
    {
      id: 1, key: 'ssti', name: 'SSTI', probe_count: 62,
      tiers: ['full', 'reduced'], risks: ['R1'],
      points: ['query', 'body', 'header', 'cookie', 'path'],
      unreachable: { fragment: 'the browser strips it before the request goes out' },
    },
    {
      id: 42, key: 'newclass', name: 'NEWCLASS', probe_count: 7,
      tiers: ['reduced'], risks: ['R0'],
      points: ['query'],
      unreachable: { cookie: 'no cookie parser reaches this sink' },
    },
    {
      id: 43, key: 'onerisk', name: 'ONERISK', probe_count: 3,
      tiers: ['reduced'], risks: ['R0'],
      points: ['body'],
      unreachable: { header: 'the sink is server side and never reads a header' },
    },
  ],
  tiers: ['reduced', 'full', 'opt_in'],
  risks: ['R0', 'R1', 'R2', 'R3'],
  slot_kinds: ['query', 'body', 'header', 'cookie', 'path'],
  encoders: ['', 'query', 'form', 'cookie'],
  oob_modes: ['', 'wildcard_dns', 'http_path'],
  encodings: ['utf8', 'base64'],
  marker_positions: ['prefix', 'suffix', 'inline'],
  detection_modes: [
    { mode: 'inherit', label: "Use the class's own oracle", requires: '' },
    { mode: 'reflect', label: 'The marker comes back in the response', requires: '' },
    { mode: 'body_regex', label: 'A regular expression matches the body', requires: 'pattern' },
    { mode: 'status_in', label: 'The response status is one of', requires: 'statuses' },
    { mode: 'time_delay', label: 'The response is slower than the baseline by', requires: 'delay_ms' },
  ],
  delivery_reasons: ['value_contains_crlf', 'slot_impossible_byte'],
};

const SETTINGS = {
  tier: 'reduced',
  classes: {
    ssti: { enabled: true, tier: 'reduced', max_risk: 'R2' },
    newclass: { enabled: false, tier: 'reduced', max_risk: 'R1' },
    onerisk: { enabled: true, tier: 'reduced', max_risk: 'R0' },
  },
  pacing: {
    requests_per_second: 3.33, concurrency: 2, per_slot_probes: 24, per_run_probes: 4000,
    browser_allowance: 0, allow_writes: false, allow_deletes: false, respect_target_budget: true,
  },
  oob: { mode: '', base: '', serves_content: false, grace_seconds: 60 },
  custom_payloads: [],
};

const VALIDATION = {
  ok: true,
  errors: [],
  warnings: [{
    field: 'oob.mode', code: 'no_collaborator',
    message: 'Classes that need a callback will report no_collaborator, which is not a clean.',
  }],
  payloads: [],
  enabled_classes: ['ssti', 'onerisk'],
  registry_violations: [],
  isolation_checks_not_run: [],
};

const SETTINGS_BODY = {
  scope_target_id: TARGET.id,
  tool: 'triage-investigate',
  settings: SETTINGS,
  defaults: SETTINGS,
  vocabulary: VOCABULARY,
  validation: VALIDATION,
  retired_classes: null,
  write_inputs: { writes: 12, deletes: 1 },
};

// THE ROUTE IS PART OF THE CONTRACT, AND THIS MOCK USED TO HIDE IT.
//
// It matched any URL ending in "/selection" and answered everything else with an empty 200. Every
// test below passed while GET /api/attack-vectors/{id}/selection 404'd against the running
// server: the only selection routes registered were the per-tool
// /{category}/{id}/{tool}/selection, and vector_scan_selection is keyed by tool, so no per-target
// selection existed at all. A test that cannot fail for the reason the feature is broken is not a
// test.
//
// So the mock is now a ROUTER: it serves exactly the two URLs the server registers, and answers
// anything else with a 404 the way an unregistered route does. selectionRoute is a variable so a
// test can move the server's route and prove the suite notices.
const SELECTION_ROUTE = `/api/attack-vectors/${TARGET.id}/selection`;
const SETTINGS_ROUTE = `/api/triage/${TARGET.id}/settings`;

// What a gorilla/mux miss actually looks like: 404 with a text body, so res.json() would throw.
// The modal must survive that on its own, which is why this is not a JSON 404.
const notFound = () => Promise.resolve({
  ok: false,
  status: 404,
  json: () => Promise.reject(new SyntaxError('Unexpected token < in JSON at position 0')),
});

let selectionBody;
let settingsBody;
let putHandler;
let selectionRoute;

beforeEach(() => {
  selectionBody = SELECTION;
  settingsBody = SETTINGS_BODY;
  putHandler = null;
  selectionRoute = SELECTION_ROUTE;
  global.fetch = vi.fn((url, init) => {
    const u = String(url);
    if (u === selectionRoute) {
      if (init && init.method === 'POST') {
        return jsonResponse({
          tool: 'triage-investigate', updated: 1, enabled: false, total: 5,
          now_selected: 3, now_eligible: 1, selected_but_unreachable: 2,
          scan_will_run: '1 of 5 vectors',
          reading: '3 vectors are selected, and 1 of the 5 total will actually be sent.',
        });
      }
      return jsonResponse(selectionBody);
    }
    if (u === SETTINGS_ROUTE) {
      if (init && init.method === 'PUT' && putHandler) return putHandler(JSON.parse(init.body));
      return jsonResponse(settingsBody);
    }
    return notFound();
  });
});

const openTab = async (name) => {
  const mapped = name === 'Investigate settings' ? 'Options' : (name === 'Endpoints' ? 'Targets' : name);
  render(<AttackVectorConfigureModal show handleClose={() => {}} activeTarget={TARGET} />);
  await waitFor(() => expect(screen.getByRole('tab', { name: new RegExp(`^${mapped}`) })).toBeInTheDocument());
  fireEvent.click(screen.getByRole('tab', { name: new RegExp(`^${mapped}`) }));
};

// ---------------------------------------------------------------------------------------------
// The pure helpers
// ---------------------------------------------------------------------------------------------

test('the selection shape is asserted, and the refusal names the keys that actually arrived', () => {
  // The exact failure that once cancelled a correctly configured 29-vector scan: the caller
  // assumed a key named "items", read zero and stopped.
  const msg = assertSelectionShape({ items: [], count: 29 });
  expect(msg).toMatch(/no vectors array/);
  expect(msg).toMatch(/count, items/);
  expect(msg).toMatch(/vectors, selected, eligible, total, scan_will_run/);
  expect(assertSelectionShape(SELECTION)).toBe('');
});

test('a vector is grouped under its host, and an unparseable URL is kept rather than dropped', () => {
  expect(domainOf('https://a.example.test/x?q=1')).toBe('a.example.test');
  expect(domainOf('a.example.test/x')).toBe('a.example.test');
  expect(domainOf('')).toBe('unknown host');

  const groups = groupByDomain(SELECTION.vectors, '');
  expect(groups.map((g) => g.domain)).toEqual(['alpha.example.test', 'beta.example.test']);
  expect(groups[0].items).toHaveLength(3);
  expect(groups[1].selected).toBe(1);
});

test('a search narrows what is shown without changing a group count', () => {
  const groups = groupByDomain(SELECTION.vectors, 'X-Probe');
  const alpha = groups.find((g) => g.domain === 'alpha.example.test');
  expect(alpha.shown).toHaveLength(1);
  // The header still reports the whole group, or an operator reads "1 of 1 selected" on three.
  expect(alpha.items).toHaveLength(3);
});

test('validation is indexed by field so a problem lands on its own control', () => {
  const index = problemsByField({
    errors: [{ field: 'pacing.per_slot_probes', code: 'budget_not_positive', message: 'zero' }],
    warnings: [{ field: 'oob.mode', code: 'no_collaborator', message: 'not a clean' }],
  });
  expect(index['pacing.per_slot_probes'][0].level).toBe('error');
  expect(index['oob.mode'][0].level).toBe('warning');
});

// ---------------------------------------------------------------------------------------------
// Tab 1
// ---------------------------------------------------------------------------------------------

// The route, asserted as a literal string, because the bug was the route and nothing else. This
// URL is registered in server/main.go as GET /attack-vectors/{scope_target_id}/selection and
// served by utils.GetTargetVectorSelection; nginx strips the /api prefix.
test('the endpoint list is read from the per-target selection route', async () => {
  render(<AttackVectorConfigureModal show handleClose={() => {}} activeTarget={TARGET} />);
  await waitFor(() => expect(screen.getByText('2 of 5 vectors will be tested')).toBeInTheDocument());

  const gets = global.fetch.mock.calls
    .filter(([, init]) => !init || !init.method || init.method === 'GET')
    .map(([u]) => String(u));
  expect(gets).toContain(`/api/attack-vectors/${TARGET.id}/selection`);
  // And EVERY selection read goes there. The per-tool route is
  // /api/{category}/{id}/{tool}/selection, keyed (scope_target_id, tool, vector_id), and it
  // cannot answer "which endpoints does the Investigate run cover".
  expect(gets.filter((u) => u.endsWith('/selection')))
    .toEqual([`/api/attack-vectors/${TARGET.id}/selection`]);
});

// THE NEGATIVE CONTROL for the test above, and the reason this file can be trusted now. With the
// server serving the OLD per-tool route only, the tab must fail visibly. If this test ever passes
// while the previous one also passes against a wrong URL, the mock has gone back to matching a
// suffix.
test('the tab reports a 404 when the selection route is not the one the server serves', async () => {
  selectionRoute = `/api/sqli/${TARGET.id}/sqlmap/selection`;
  render(<AttackVectorConfigureModal show handleClose={() => {}} activeTarget={TARGET} />);
  await waitFor(() => expect(screen.getByText(/HTTP 404/)).toBeInTheDocument());
  expect(screen.queryByText('2 of 5 vectors will be tested')).not.toBeInTheDocument();
});

test('a write goes to the same per-target route the list was read from', async () => {
  render(<AttackVectorConfigureModal show handleClose={() => {}} activeTarget={TARGET} />);
  await waitFor(() => expect(screen.getByText('alpha.example.test')).toBeInTheDocument());
  fireEvent.click(within(screen.getByTestId('endpoint-rows')).getAllByRole('checkbox')[0]);
  fireEvent.click(screen.getByRole('button', { name: 'Save' }));

  await waitFor(() => {
    const post = global.fetch.mock.calls.find(([, init]) => init && init.method === 'POST');
    expect(post).toBeTruthy();
    expect(String(post[0])).toBe(`/api/attack-vectors/${TARGET.id}/selection`);
  });
});

test('the endpoint tab shows the SERVER counts, not a sum over the rows', async () => {
  render(<AttackVectorConfigureModal show handleClose={() => {}} activeTarget={TARGET} />);
  await waitFor(() => expect(screen.getByText('2 of 5 vectors will be tested')).toBeInTheDocument());
  expect(screen.getByText(/^4 selected, 1 switched off\.$/)).toBeInTheDocument();
  // The gap between chosen and sent is stated. Without it a clean result for 5 vectors reads as
  // 5 tested when 2 were.
  expect(screen.getByText(/2 selected vectors cannot be tested/)).toBeInTheDocument();
});

test('endpoints are grouped by domain, hosts alphabetical', async () => {
  render(<AttackVectorConfigureModal show handleClose={() => {}} activeTarget={TARGET} />);
  await waitFor(() => expect(screen.getByText('alpha.example.test')).toBeInTheDocument());
  const rows = screen.getByTestId('endpoint-rows');
  const hosts = within(rows).getAllByText(/example\.test$/).map((el) => el.textContent);
  expect(hosts).toEqual(['alpha.example.test', 'beta.example.test']);
});

test('a whole domain is selected by named ids, never by all:true', async () => {
  render(<AttackVectorConfigureModal show handleClose={() => {}} activeTarget={TARGET} />);
  await waitFor(() => expect(screen.getByText('alpha.example.test')).toBeInTheDocument());
  const rows = screen.getByTestId('endpoint-rows');
  // The first "None" inside the list belongs to the first domain group.
  fireEvent.click(within(rows).getAllByText('None')[0]);
  fireEvent.click(screen.getByRole('button', { name: 'Save' }));

  await waitFor(() => {
    const post = global.fetch.mock.calls.find(([, init]) => init && init.method === 'POST');
    expect(post).toBeTruthy();
    const body = JSON.parse(post[1].body);
    // all:true resolves against every vector the server has, not the three on this host, so a
    // group action has to name its ids or it acts on the whole table.
    expect(body.all).toBeUndefined();
    expect(body.vector_ids).toEqual(['v3', 'v4', 'v5']);
    expect(body.enabled).toBe(false);
  });
});

test('deselecting one endpoint posts just that vector and shows the server reading', async () => {
  render(<AttackVectorConfigureModal show handleClose={() => {}} activeTarget={TARGET} />);
  await waitFor(() => expect(screen.getByText('alpha.example.test')).toBeInTheDocument());
  fireEvent.click(screen.getByLabelText('POST https://alpha.example.test/c body'));
  fireEvent.click(screen.getByRole('button', { name: 'Save' }));

  await waitFor(() => {
    const post = global.fetch.mock.calls.find(([, init]) => init && init.method === 'POST');
    expect(post).toBeTruthy();
    expect(JSON.parse(post[1].body)).toEqual({ vector_ids: ['v3'], enabled: false });
  });
  await waitFor(() => expect(
    screen.getAllByText(/3 vectors are selected, and 1 of the 5 total/).length,
  ).toBeGreaterThan(0));
});

test('an endpoint reply without a vectors array is refused, not read as an empty selection', async () => {
  selectionBody = { items: [], count: 29 };
  render(<AttackVectorConfigureModal show handleClose={() => {}} activeTarget={TARGET} />);
  await waitFor(() => expect(screen.getByText(/no vectors array/)).toBeInTheDocument());
  // And nothing claims a zero: no count is drawn at all.
  expect(screen.queryByText(/will be tested/)).toBeNull();
  expect(screen.queryByText(/^\d+ selected/)).toBeNull();
});

test('the search box filters the endpoint rows', async () => {
  render(<AttackVectorConfigureModal show handleClose={() => {}} activeTarget={TARGET} />);
  await waitFor(() => expect(screen.getByText('alpha.example.test')).toBeInTheDocument());
  fireEvent.change(screen.getByLabelText('Filter vectors'), { target: { value: 'beta' } });
  await waitFor(() => expect(screen.queryByText('alpha.example.test')).toBeNull());
  expect(screen.getByText('beta.example.test')).toBeInTheDocument();
});

// ---------------------------------------------------------------------------------------------
// Tab 2
// ---------------------------------------------------------------------------------------------

test('the class list is built from the served vocabulary, including a class no list here knows', async () => {
  await openTab('Investigate settings');
  // If the form were hand written this would pass with the server sending nothing at all, so the
  // fixture names a class that appears in no constant in this app.
  await waitFor(() => expect(screen.getByText('NEWCLASS')).toBeInTheDocument());
  // The full name is read first, and the short code stays beside it.
  expect(screen.getByText('Server-side template injection')).toBeInTheDocument();
  expect(screen.getByText('SSTI')).toBeInTheDocument();
  expect(screen.getByText(/^7 tests/)).toBeInTheDocument();
  expect(screen.getByText('2 of 3 classes enabled.')).toBeInTheDocument();
});

// The count and the list are whatever the server hands over. The placeholder classifier used to
// arrive in that list, enabled, and the line above it read "11 of 11 classes enabled" for a class
// that plans nothing and sends nothing. The filter belongs on the server, so what is asserted
// here is that this screen adds nothing of its own to what it was given.
test('the class list is exactly the served list, with nothing added and nothing assumed', async () => {
  await openTab('Investigate settings');
  await waitFor(() => expect(screen.getByText('NEWCLASS')).toBeInTheDocument());
  const names = VOCABULARY.classes.map((c) => c.name);
  names.forEach((n) => expect(screen.getByText(n)).toBeInTheDocument());
  expect(screen.queryByText('EXAMPLE')).toBeNull();
  expect(screen.getByText(`2 of ${names.length} classes enabled.`)).toBeInTheDocument();
});

test('changing the default depth takes the classes on the old default with it', () => {
  const cfg = {
    tier: 'reduced',
    classes: { ssti: { tier: 'reduced', enabled: true }, sql: { tier: 'opt_in' }, onerisk: { tier: 'reduced' } },
  };
  const classes = [
    { key: 'ssti', tiers: ['reduced', 'full'] },
    { key: 'sql', tiers: ['reduced', 'full', 'opt_in'] },
    { key: 'onerisk', tiers: ['reduced'] },
  ];
  expect(withDefaultDepth(cfg, classes, 'full')).toEqual({
    tier: 'full',
    classes: { ssti: { tier: 'full', enabled: true }, sql: { tier: 'opt_in' }, onerisk: { tier: 'reduced' } },
  });
});

test('a class with one tier gets no depth control, and one with two does', async () => {
  await openTab('Investigate settings');
  await waitFor(() => expect(screen.getByText('NEWCLASS')).toBeInTheDocument());
  expect(screen.getByLabelText('Depth for Server-side template injection')).toBeInTheDocument();
  expect(screen.queryByLabelText('Depth for NEWCLASS')).toBeNull();
  // Words on the screen, and the saved codes under them.
  const depths = within(screen.getByLabelText('Depth for Server-side template injection')).getAllByRole('option');
  expect(depths.map((o) => [o.value, o.textContent])).toEqual([['reduced', 'Quick'], ['full', 'Full']]);
});

// ---------------------------------------------------------------------------------------------
// the risk ceiling offers the class's own levels, not the global vocabulary
// ---------------------------------------------------------------------------------------------

test('the risk levels offered are the class\'s own, and the global vocabulary is not one of them', () => {
  // The four global tiers rendered for every class, so "up to R2" appeared on classes whose every
  // probe is R0. The ceiling is a refusal: above the top probe it refuses nothing.
  expect(riskChoicesFor({ risks: ['R0'] }, 'R0')).toEqual(['R0']);
  expect(riskChoicesFor({ risks: ['R0', 'R2'] }, 'R2')).toEqual(['R0', 'R2']);
  // The stored value is kept even when the class does not declare it, because a select whose
  // value matches no option renders blank and a blank ceiling reads as no ceiling.
  expect(riskChoicesFor({ risks: ['R0'] }, 'R2')).toEqual(['R0', 'R2']);
  expect(riskChoicesFor({ risks: [] }, '')).toEqual([]);
  // Ordered by depth rather than alphabetically, so the list reads as a ladder.
  expect(riskChoicesFor({ risks: ['R3', 'R1', 'R0'] }, '')).toEqual(['R0', 'R1', 'R3']);
});

test('a class with one risk level gets no ceiling control, and one with two does', async () => {
  await openTab('Investigate settings');
  await waitFor(() => expect(screen.getByText('ONERISK')).toBeInTheDocument());

  // ONERISK declares R0 and is stored at R0: there is nothing to choose, so there is no control,
  // the same rule the depth control follows.
  expect(screen.queryByLabelText('What a test may do for ONERISK')).toBeNull();

  // SSTI declares R1 and the stored document says R2, which is the shape every document saved
  // before this change has. Both stay offered, and the select is not blank.
  const select = screen.getByLabelText('What a test may do for Server-side template injection');
  expect(within(select).getAllByRole('option').map((o) => o.textContent)).toEqual(['Save a harmless value', 'Create or change records']);
  expect(select).toHaveValue('R2');
  // R3 is in the global vocabulary and in no class here, so it must not be offered anywhere.
  expect(screen.queryByText('Damage data or slow the server down')).toBeNull();
});

test('a ceiling that refuses some of the class\'s probes is reported on that control', async () => {
  settingsBody = {
    ...SETTINGS_BODY,
    validation: {
      ...VALIDATION,
      warnings: [{
        field: 'classes.ssti.max_risk', code: 'risk_ceiling_refuses_some_probes',
        message: 'SSTI also declares probes at R2, above this R1 ceiling. Those are refused on safety grounds and recorded as unknown, never as clean.',
      }],
    },
  };
  await openTab('Investigate settings');
  await waitFor(() => expect(screen.getByText(/above this R1 ceiling/)).toBeInTheDocument());
  expect(screen.getByText(/never as clean/)).toBeInTheDocument();
});

// ---------------------------------------------------------------------------------------------

test('the tab says what the Investigate button does with what is configured here', async () => {
  // The screen stored a document nothing read, which is a tab claiming to configure a scan it did
  // not drive. StartTriageRun reads it now, so the sentence is a statement rather than a caveat.
  await openTab('Investigate settings');
  await waitFor(() => expect(
    screen.getByText(/first checks which values come back in a response\. Then it runs the attack checks/),
  ).toBeInTheDocument());
});

test('a point the class never reaches is shown with the reason rather than omitted', async () => {
  await openTab('Investigate settings');
  await waitFor(() => expect(screen.getByText('NEWCLASS')).toBeInTheDocument());
  const never = screen.getByText(/Not possible in: cookie/, { selector: 'span' });
  expect(never).toHaveAttribute('title', 'Cookie: no cookie parser reaches this sink');
  // One word for the part after #, here and in the lists of vectors.
  expect(screen.getByText(/Not possible in: hash/, { selector: 'span' })).toBeInTheDocument();
});

test('a warning from the stored document is rendered at its own field', async () => {
  await openTab('Investigate settings');
  await waitFor(() => expect(
    screen.getByText(/report no_collaborator, which is not a clean/),
  ).toBeInTheDocument());
});

test('save PUTs the whole document and reports what would run', async () => {
  let sent = null;
  putHandler = (body) => {
    sent = body;
    return jsonResponse({ scope_target_id: TARGET.id, saved: true, settings: body.settings, validation: VALIDATION, retired_classes: [] });
  };
  await openTab('Investigate settings');
  await waitFor(() => expect(screen.getByText('NEWCLASS')).toBeInTheDocument());
  fireEvent.click(screen.getByText('Save'));

  await waitFor(() => expect(sent).toBeTruthy());
  // Whole document, not a diff: a partial write to a full-document endpoint wipes what it omits.
  // session_renewal joins the document here: the PUT is a REPLACE, so a field the form does not
  // send is a field the server stores at its zero value.
  expect(Object.keys(sent.settings).sort()).toEqual(
    ['classes', 'custom_payloads', 'oob', 'pacing', 'session_renewal', 'tier'],
  );
  expect(sent.settings.classes.newclass).toEqual({ enabled: false, tier: 'reduced', max_risk: 'R1' });
  // A class whose ceiling control is not rendered still travels in the document at its stored
  // value. Dropping it would be a partial write to a full-document endpoint.
  expect(sent.settings.classes.onerisk).toEqual({ enabled: true, tier: 'reduced', max_risk: 'R0' });
  await waitFor(() => expect(screen.getByText(/Saved\. 2 attack classes will run\./)).toBeInTheDocument());

  // The server's normalised document is the new baseline, so a saved form is a clean form.
  expect(screen.queryByText(/has unsaved changes/)).not.toBeInTheDocument();
});

test('requests that change data have two switches, off, with what they leave out', async () => {
  let sent = null;
  putHandler = (body) => {
    sent = body;
    return jsonResponse({ scope_target_id: TARGET.id, saved: true, settings: body.settings, validation: VALIDATION, retired_classes: [] });
  };
  await openTab('Investigate settings');
  const writes = await screen.findByLabelText('Also test POST, PUT and PATCH (this writes to the target)');
  const deletes = screen.getByLabelText('Also test DELETE (this deletes data on the target)');
  expect(writes).not.toBeChecked();
  expect(deletes).not.toBeChecked();
  expect(screen.getByText(/12 of the chosen inputs are left out because this is off\./)).toBeInTheDocument();
  expect(screen.getByText(/1 of the chosen inputs is left out because this is off\./)).toBeInTheDocument();

  fireEvent.click(writes);
  expect(screen.getByText(/12 of the chosen inputs are tested this way\./)).toBeInTheDocument();
  fireEvent.click(screen.getByText('Save'));
  await waitFor(() => expect(sent).toBeTruthy());
  expect(sent.settings.pacing.allow_writes).toBe(true);
  expect(sent.settings.pacing.allow_deletes).toBe(false);
});

test('a refused save keeps the typed document and puts each problem on its control', async () => {
  putHandler = () => jsonResponse({
    error: 'invalid_settings',
    saved: false,
    settings: SETTINGS,
    validation: {
      ok: false,
      errors: [{
        field: 'pacing.per_slot_probes', code: 'budget_not_positive',
        message: 'A per-slot budget of zero makes every slot report exhausted rather than tested.',
      }],
      warnings: [],
      payloads: [],
      enabled_classes: ['ssti'],
      registry_violations: [],
      isolation_checks_not_run: [],
    },
  }, false, 400);

  await openTab('Investigate settings');
  await waitFor(() => expect(screen.getByLabelText('Requests per input')).toBeInTheDocument());
  fireEvent.change(screen.getByLabelText('Requests per input'), { target: { value: '0' } });
  fireEvent.click(screen.getByText('Save'));

  await waitFor(() => expect(
    screen.getByText(/A per-slot budget of zero makes every slot report exhausted/),
  ).toBeInTheDocument());
  // Nothing was written, so the form still holds what the operator typed.
  expect(screen.getByLabelText('Requests per input')).toHaveValue(0);
});

// ---------------------------------------------------------------------------------------------
// The custom payload editor
// ---------------------------------------------------------------------------------------------

const addPayload = async () => {
  await openTab('Investigate settings');
  await waitFor(() => expect(screen.getByText('Add payload')).toBeInTheDocument());
  fireEvent.click(screen.getByText('Add payload'));
  await waitFor(() => expect(screen.getByLabelText('Attack class for cp-1')).toBeInTheDocument());
};

test('a payload must be given exactly one class, and there is no all', async () => {
  await addPayload();
  const select = screen.getByLabelText('Attack class for cp-1');
  const options = within(select).getAllByRole('option').map((o) => o.textContent);
  expect(options).toEqual([
    'Choose one', 'Server-side template injection (62 tests)', 'NEWCLASS (7 tests)', 'ONERISK (3 tests)',
  ]);
  expect(options.some((o) => /all/i.test(o))).toBe(false);
  expect(select).toHaveValue('');
});

test('a payload must be given a detection rule, and inherit is a choice rather than the default', async () => {
  await addPayload();
  const select = screen.getByLabelText('Detection mode for cp-1');
  expect(select).toHaveValue('');
  const options = within(select).getAllByRole('option').map((o) => o.textContent);
  expect(options[0]).toBe('Choose one');
  expect(options).toContain("Use the class's own oracle");

  // The mode that needs a pattern grows the field that carries it.
  expect(screen.queryByLabelText('Detection pattern for cp-1')).toBeNull();
  fireEvent.change(select, { target: { value: 'body_regex' } });
  expect(screen.getByLabelText('Detection pattern for cp-1')).toBeInTheDocument();
});

test('an insertion point the chosen class never reaches cannot be ticked', async () => {
  await addPayload();
  fireEvent.change(screen.getByLabelText('Attack class for cp-1'), { target: { value: 'newclass' } });
  const cookie = screen.getByLabelText('Cookie');
  expect(cookie).toBeDisabled();
  expect(screen.getByLabelText('Query')).not.toBeDisabled();
});

test('a collision refusal is shown on the payload, naming what already owns those bytes', async () => {
  putHandler = () => jsonResponse({
    error: 'invalid_settings',
    saved: false,
    settings: SETTINGS,
    validation: {
      ok: false,
      errors: [{
        field: 'custom_payloads[0].payload', code: 'payload_collision',
        message: 'These bytes are already the shipped probe sql/boolean-1 of class SQL. Two probes with the same payload cannot be told apart when one is blocked, so a block on either records the other as clean.',
      }],
      warnings: [],
      payloads: [{
        index: 0, id: 'cp-1', class: 'ssti', ok: false, probe_id: 'custom/ssti/cp-1', logical_len: 12,
        delivery: [],
        problems: [],
      }],
      enabled_classes: ['ssti'],
      registry_violations: [],
      isolation_checks_not_run: [],
    },
  }, false, 400);

  await addPayload();
  fireEvent.click(screen.getByText('Save'));
  await waitFor(() => expect(
    screen.getByText(/already the shipped probe sql\/boolean-1 of class SQL/),
  ).toBeInTheDocument());
});

test("the server's delivery check is shown per insertion point, and delivered is not enough", async () => {
  putHandler = () => jsonResponse({
    error: 'invalid_settings',
    saved: false,
    settings: SETTINGS,
    validation: {
      ok: false,
      errors: [],
      warnings: [],
      payloads: [{
        index: 0, id: 'cp-1', class: 'ssti', ok: false, probe_id: 'custom/ssti/cp-1', logical_len: 9,
        delivery: [
          { point: 'query', encoder: 'query', delivered: true, survived: 'encoded', proven: true },
          {
            point: 'cookie', encoder: 'cookie', delivered: true, survived: 'mangled', proven: false,
            reason: 'slot_impossible_byte',
            detail: 'a semicolon in a cookie value is split by any RFC 6265 parser',
          },
        ],
        problems: [],
      }],
      enabled_classes: ['ssti'],
      registry_violations: [],
      isolation_checks_not_run: [],
    },
  }, false, 400);

  await addPayload();
  fireEvent.click(screen.getByText('Save'));
  await waitFor(() => expect(screen.getByText(/arrives encoded/)).toBeInTheDocument());
  // The cookie row is the one that looks fine and is not: delivered true, proven false.
  expect(screen.getByText(/split by any RFC 6265 parser/)).toBeInTheDocument();
});

test('a retired class is named rather than silently dropped', async () => {
  // Both a class the register dropped and the placeholder that was never an attack class arrive
  // here, and the one honest thing they share is that nothing would run them.
  settingsBody = { ...SETTINGS_BODY, retired_classes: ['example', 'ldap'] };
  await openTab('Investigate settings');
  await waitFor(() => expect(
    screen.getByText(/Removed from these settings, because the app no longer has these checks/),
  ).toBeInTheDocument());
  expect(screen.getByText(/example, ldap/)).toBeInTheDocument();
});

// ---------------------------------------------------------------------------------------------
// AUTOMATIC SESSION RENEWAL
// ---------------------------------------------------------------------------------------------
//
// The measurement behind this section: the bearer on the estate this form was built against is a
// fifteen minute JWT and a full Investigate run takes twenty nine minutes, so more than half of
// every authenticated run went out with a credential that had already died.
//
// The whole point of the control is that it may not be offered until the framework has PERFORMED
// a refresh and watched a different working credential come back, so most of these tests are
// about what the screen does when it may not offer it. A greyed switch with no sentence is the
// same failure as no switch at all: the operator cannot tell whether the feature is broken, not
// applicable, or one action away.

// A gate that refuses, with the shape the server actually serves.
const GATE_UNPROVEN = {
  evaluated: true,
  offerable: false,
  code: 'no_credential_proven',
  reason: 'Automatic renewal cannot be turned on: the framework has never performed a refresh of any credential on this target and watched a new working credential come back. Until it has, renewal would be a promise nothing measured supports. A refresh mechanism was found but has never been exercised: refresh once from the Session Manager, which records the proof if a different working credential comes back.',
  run_estimate_seconds: 1201,
  run_estimate_basis: 'an estimated 20m1s: 4000 probes at 3.33 per second',
  evaluated_at: '2026-09-20T12:30:00Z',
  options: [{
    token_id: 'tok-1',
    name: 'app bearer',
    carrier: 'Authorization header',
    kind: 'jwt',
    fingerprint: 'aaaa1111',
    is_active: true,
    usable: false,
    code: 'never_proven',
    reason: 'A refresh mechanism exists (oauth_refresh_token at login.example.test) but it has NEVER been exercised, so nothing here shows it yields a working credential. Refresh once from the Session Manager: if a different credential comes back the proof is recorded and this control becomes available.',
    ttl_known: true,
    ttl_seconds: 900,
    ttl_display: '15m (parsed: exp minus iat)',
    ttl_provenance: 'parsed',
    ttl_evidence: 'exp minus iat',
    ttl_is_upper_bound: false,
    expiry_display: '2026-09-20T12:39:00Z (parsed)',
    expiry_style: 'absolute',
    survives_run: false,
    survives_known: true,
    survives_why: '9m of life left against a 20m1s run',
    interval_seconds: 450,
    interval_known: true,
    interval_basis: 'half of the measured 15m lifetime (parsed: exp minus iat), which leaves one full retry window before it expires',
    refresh_status: 'available',
    refresh_mechanism: 'oauth_refresh_token',
    mint_host: 'login.example.test',
    mint_in_scope: true,
    proven_at: '0001-01-01T00:00:00Z',
    proof_age_seconds: 0,
    proof_window_seconds: 900,
    proof_window_basis: 'the measured 15m lifetime (parsed)',
    refresh_evidence: ['3 captured response(s) carry a refresh_token field'],
    warnings: [],
  }],
};

// The same gate once a refresh was actually performed.
const GATE_PROVEN = {
  ...GATE_UNPROVEN,
  offerable: true,
  code: 'offerable',
  reason: '1 of 1 credential(s) have a refresh the framework has performed and watched return a different working credential.',
  options: [{
    ...GATE_UNPROVEN.options[0],
    usable: true,
    code: 'proven',
    reason: 'A refresh was performed 2m ago and a DIFFERENT working credential came back. The proof is held to the measured 15m lifetime (parsed).',
    refresh_status: 'proven',
    proven_at: '2026-09-20T12:28:00Z',
    proof_age_seconds: 120,
  }],
};

const renewalBody = (gate, renewal) => ({
  ...SETTINGS_BODY,
  settings: { ...SETTINGS, session_renewal: renewal || { enabled: false, token_id: '', interval_seconds: 0 } },
  renewal_gate: gate,
});

test('the renewal control is not offerable until a refresh has been proven, and it says why', async () => {
  settingsBody = renewalBody(GATE_UNPROVEN);
  await openTab('Investigate settings');
  await waitFor(() => expect(screen.getByText('Session renewal')).toBeInTheDocument());

  const toggle = screen.getByLabelText('Renew the session automatically during a run');
  expect(toggle).toBeDisabled();
  expect(toggle).not.toBeChecked();

  // The refusal has to be on the screen and has to name the action that lifts it. A greyed
  // control with no sentence sends the operator looking for a bug that is not there.
  expect(screen.getByText(/has NEVER been exercised/)).toBeInTheDocument();
  expect(screen.getByText(/Refresh once from the Session Manager/)).toBeInTheDocument();
});

test('the control becomes available once the framework has actually refreshed the session', async () => {
  settingsBody = renewalBody(GATE_PROVEN);
  await openTab('Investigate settings');
  await waitFor(() => expect(screen.getByText('Session renewal')).toBeInTheDocument());

  const toggle = screen.getByLabelText('Renew the session automatically during a run');
  expect(toggle).not.toBeDisabled();
  expect(screen.getByText(/DIFFERENT working credential came back/)).toBeInTheDocument();
});

test('a gate the server did not evaluate leaves the control off rather than assuming it is fine', async () => {
  settingsBody = { ...SETTINGS_BODY, renewal_gate: undefined };
  await openTab('Investigate settings');
  await waitFor(() => expect(screen.getByText('Session renewal')).toBeInTheDocument());

  expect(screen.getByLabelText('Renew the session automatically during a run')).toBeDisabled();
  expect(screen.getByText(/could not check if this session can be renewed/)).toBeInTheDocument();
});

test('the interval shown is the measured one, with the measurement it came from', async () => {
  settingsBody = renewalBody(GATE_PROVEN, { enabled: true, token_id: 'tok-1', interval_seconds: 0 });
  await openTab('Investigate settings');
  await waitFor(() => expect(screen.getByText('Session renewal')).toBeInTheDocument());

  // The number, the lifetime it was halved from, and where that lifetime came from.
  expect(screen.getByText(/every 450s/)).toBeInTheDocument();
  expect(screen.getByText(/half of the measured 15m lifetime/)).toBeInTheDocument();
  expect(screen.getByText(/15m \(parsed: exp minus iat\)/)).toBeInTheDocument();
  // And the measurement the whole feature exists for.
  expect(screen.getByText(/9m of life left against a 20m1s run/)).toBeInTheDocument();
});

test('an unmeasured lifetime says so where the interval is chosen, and offers no number', async () => {
  const gate = {
    ...GATE_PROVEN,
    options: [{
      ...GATE_PROVEN.options[0],
      ttl_known: false,
      ttl_seconds: 0,
      ttl_display: 'UNKNOWN',
      ttl_provenance: 'unknown',
      ttl_evidence: '',
      interval_known: false,
      interval_seconds: 0,
      interval_basis: 'neither a lifetime nor an observed lower bound has ever been measured for this credential, so no interval can be derived from a measurement',
      warnings: ['The lifetime of this credential has never been measured, so no interval can be derived from one; any interval used is a figure you supplied.'],
    }],
  };
  settingsBody = renewalBody(gate, { enabled: true, token_id: 'tok-1', interval_seconds: 0 });
  await openTab('Investigate settings');
  await waitFor(() => expect(screen.getByText('Session renewal')).toBeInTheDocument());

  expect(screen.getByText('UNKNOWN')).toBeInTheDocument();
  expect(screen.getByText(/no interval can be derived from a measurement/)).toBeInTheDocument();
  expect(screen.queryByText(/every 450s/)).not.toBeInTheDocument();
  expect(screen.getByText(/a figure you supplied/)).toBeInTheDocument();
});

test('an upper-bound lifetime is flagged at the point the interval is chosen', async () => {
  const gate = {
    ...GATE_PROVEN,
    options: [{
      ...GATE_PROVEN.options[0],
      ttl_is_upper_bound: true,
      ttl_evidence: 'exp minus nbf; the token carries no iat, and nbf is an upper bound on the lifetime',
      warnings: ['The measured lifetime is an UPPER BOUND, so the real one may be shorter and a schedule derived from it may fire after the credential is already dead.'],
    }],
  };
  settingsBody = renewalBody(gate, { enabled: true, token_id: 'tok-1', interval_seconds: 0 });
  await openTab('Investigate settings');
  await waitFor(() => expect(screen.getByText('Session renewal')).toBeInTheDocument());
  expect(screen.getByText(/UPPER BOUND/)).toBeInTheDocument();
});

test('a proof that broke since takes the control away and says what failed', async () => {
  const gate = {
    ...GATE_UNPROVEN,
    reason: 'Automatic renewal cannot be turned on: One credential WAS proven and a refresh has failed since.',
    options: [{
      ...GATE_UNPROVEN.options[0],
      usable: false,
      code: 'proof_broken',
      refresh_status: 'proven',
      proven_at: '2026-09-20T12:26:00Z',
      proof_age_seconds: 240,
      reason: 'A refresh WAS proven 4m ago, and a refresh has FAILED since (replay_failed, 1m30s ago: the linked auth flow returned 401 at step 2). The proof describes what used to happen, so renewal is not offered until a refresh succeeds again.',
    }],
  };
  // Stored as ON. The proof has since broken, so the screen must show it as unavailable rather
  // than as on: a setting that was true once and stays true forever is the stale proof itself.
  settingsBody = renewalBody(gate, { enabled: true, token_id: 'tok-1', interval_seconds: 0 });
  await openTab('Investigate settings');
  await waitFor(() => expect(screen.getByText('Session renewal')).toBeInTheDocument());

  const toggle = screen.getByLabelText('Renew the session automatically during a run');
  expect(toggle).toBeDisabled();
  expect(toggle).not.toBeChecked();
  expect(screen.getByText(/replay_failed/)).toBeInTheDocument();
  expect(screen.getByText(/returned 401 at step 2/)).toBeInTheDocument();
});

test('a credential the gate refuses cannot be picked, and its reason is shown beside it', async () => {
  const gate = {
    ...GATE_PROVEN,
    reason: '1 of 2 credential(s) have a refresh the framework has performed and watched return a different working credential.',
    options: [
      GATE_PROVEN.options[0],
      {
        ...GATE_UNPROVEN.options[0],
        token_id: 'tok-2',
        name: 'sso bearer',
        usable: false,
        code: 'mint_out_of_scope',
        reason: "A refresh mechanism was found (oauth_refresh_token at sso.vendor.test) but that host is outside this engagement's scope, so the framework must not mint from it.",
      },
    ],
  };
  settingsBody = renewalBody(gate, { enabled: true, token_id: 'tok-1', interval_seconds: 0 });
  await openTab('Investigate settings');
  await waitFor(() => expect(screen.getByText('Session renewal')).toBeInTheDocument());

  const picker = screen.getByLabelText('Session to renew');
  const values = Array.from(picker.querySelectorAll('option')).map((o) => o.value);
  expect(values).toContain('tok-1');
  expect(values).not.toContain('tok-2');
  // Refused, not hidden: the operator has to be able to see that sso bearer exists and why it is
  // not on the list.
  expect(screen.getByText(/sso bearer/)).toBeInTheDocument();
  expect(screen.getByText(/outside this engagement/)).toBeInTheDocument();
});

test('the renewal settings go out in the same whole-document PUT as everything else', async () => {
  settingsBody = renewalBody(GATE_PROVEN);
  let sent = null;
  putHandler = (body) => { sent = body; return jsonResponse({ ...renewalBody(GATE_PROVEN), saved: true }); };
  await openTab('Investigate settings');
  await waitFor(() => expect(screen.getByText('Session renewal')).toBeInTheDocument());

  fireEvent.click(screen.getByLabelText('Renew the session automatically during a run'));
  fireEvent.click(screen.getByText('Save'));
  await waitFor(() => expect(sent).not.toBeNull());

  expect(sent.settings.session_renewal).toEqual({ enabled: true, token_id: 'tok-1', interval_seconds: 0 });
  // And the rest of the document is still there: a partial PUT to a whole-document endpoint is
  // how seven columns got wiped on fifty-eight rows in this codebase once already.
  expect(sent.settings.classes).toBeTruthy();
  expect(sent.settings.pacing).toBeTruthy();
});

test('a refusal from the server lands on the renewal control itself', async () => {
  settingsBody = renewalBody(GATE_UNPROVEN, { enabled: true, token_id: 'tok-1', interval_seconds: 0 });
  settingsBody = {
    ...settingsBody,
    validation: {
      ...VALIDATION,
      ok: false,
      errors: [{
        field: 'session_renewal.enabled',
        code: 'renewal_never_proven',
        message: 'Automatic renewal cannot be switched on for app bearer. A refresh mechanism exists but it has NEVER been exercised.',
      }],
    },
  };
  await openTab('Investigate settings');
  await waitFor(() => expect(screen.getByText('Session renewal')).toBeInTheDocument());
  expect(screen.getByText(/cannot be switched on for app bearer/)).toBeInTheDocument();
});

// A select whose value matches no option renders BLANK, and a blank credential picker beside an
// enabled switch is a screen that says renewal is configured for nothing. The stored credential
// going unavailable must not produce that, and must not quietly re-point the switch either.
test('a stored credential the gate now refuses leaves the picker valid and the switch off', async () => {
  const gate = {
    ...GATE_PROVEN,
    options: [
      GATE_PROVEN.options[0],
      {
        ...GATE_UNPROVEN.options[0],
        token_id: 'tok-2',
        name: 'old bearer',
        usable: false,
        code: 'proof_stale',
        reason: 'The refresh was proven 20m ago, which is older than the measured 15m lifetime (parsed).',
      },
    ],
  };
  settingsBody = renewalBody(gate, { enabled: true, token_id: 'tok-2', interval_seconds: 0 });
  await openTab('Investigate settings');
  await waitFor(() => expect(screen.getByText('Session renewal')).toBeInTheDocument());

  const picker = screen.getByLabelText('Session to renew');
  expect(picker.value).toBe('tok-1');
  expect(screen.getByLabelText('Renew the session automatically during a run')).not.toBeChecked();
  expect(screen.getByText(/can no longer be renewed/)).toBeInTheDocument();
  expect(screen.getByText(/older than the measured 15m lifetime/)).toBeInTheDocument();
});

// A document stored with renewal ON whose proof has since broken renders with the switch OFF and
// DISABLED, and the server refuses the whole document while it still says on. If the PUT carried
// the stored value the form would be wedged: every save 400s on a control the operator cannot
// reach. What goes out is what is on the screen, and the screen says so in words.
test('a renewal the gate has revoked is sent as off rather than wedging every save', async () => {
  const gate = {
    ...GATE_UNPROVEN,
    options: [{
      ...GATE_UNPROVEN.options[0],
      usable: false,
      code: 'proof_broken',
      reason: 'A refresh WAS proven 4m ago, and a refresh has FAILED since (replay_failed).',
    }],
  };
  settingsBody = renewalBody(gate, { enabled: true, token_id: 'tok-1', interval_seconds: 0 });
  let sent = null;
  putHandler = (body) => { sent = body; return jsonResponse({ ...renewalBody(gate), saved: true }); };

  await openTab('Investigate settings');
  await waitFor(() => expect(screen.getByText('Session renewal')).toBeInTheDocument());
  expect(screen.getByText(/no longer allowed, so it is shown off/)).toBeInTheDocument();

  fireEvent.click(screen.getByText('Save'));
  await waitFor(() => expect(sent).not.toBeNull());
  expect(sent.settings.session_renewal.enabled).toBe(false);
  expect(sent.settings.session_renewal.token_id).toBe('tok-1');
});

// ---------------------------------------------------------------------------------------------
// TAKING THE PROOF THE GATE DEMANDS
// ---------------------------------------------------------------------------------------------
//
// THE DEFECT THESE PIN. The gate refuses until the framework has performed a refresh and watched a
// different working credential come back, and nothing in the framework wrote that proof:
// RecordRefreshProof had no production caller at all. The refusal's own advice, "refresh once from
// the Session Manager", could not lift it on ANY application, because the Session Manager's
// refresh records a different event that is not a proof. The control was correct and permanently
// unreachable.

test('only a refusal a refresh could lift is offered a prove button', () => {
  const base = GATE_UNPROVEN.options[0];

  // The three a refresh answers.
  ['never_proven', 'proof_stale', 'proof_broken'].forEach((code) => {
    const action = renewalProofAction({ ...base, usable: false, code });
    expect(action).not.toBeNull();
    expect(action.tokenId).toBe('tok-1');
    expect(action.what).toMatch(/Runs the recorded login/);
  });

  // An out-of-scope mint gets NO button. Offering one is offering to do what the engagement
  // forbids, and the gate's reason stays on screen in its place.
  expect(renewalProofAction({ ...base, usable: false, code: 'mint_out_of_scope' })).toBeNull();
  // And the ones a refresh cannot help with.
  ['no_mechanism_found', 'non_expiring', 'no_credential_value'].forEach((code) => {
    expect(renewalProofAction({ ...base, usable: false, code })).toBeNull();
  });
  // A credential that is already usable is not offered one either.
  expect(renewalProofAction({ ...base, usable: true, code: 'proven' })).toBeNull();
  expect(renewalProofAction(null)).toBeNull();
});

test('the proof sentence is the server answer, and says plainly when nothing was sent', () => {
  expect(renewalProofSentence(null)).toBe('');
  const refused = renewalProofSentence({
    attempted: false,
    code: 'mint_out_of_scope',
    detail: 'The linked auth flow would send to sso.vendor.test, which is outside this engagement.',
  });
  expect(refused).toContain('Nothing was sent.');
  expect(refused).toContain('sso.vendor.test');

  const proven = renewalProofSentence({
    attempted: true,
    proven: true,
    code: 'proven',
    detail: 'A refresh was performed: a DIFFERENT credential came back (aaaa1111 became bbbb2222).',
  });
  expect(proven).toContain('The renewal works.');
  expect(proven).toContain('aaaa1111 became bbbb2222');
});

test('pressing prove asks the server to take one, and the gate it answers with is what the screen then shows', async () => {
  settingsBody = renewalBody(GATE_UNPROVEN);
  let sentBody = null;
  putHandler = (body) => {
    sentBody = body;
    return jsonResponse({
      ...renewalBody(GATE_PROVEN),
      saved: true,
      refresh_proof: {
        token_id: 'tok-1',
        code: 'proven',
        attempted: true,
        proven: true,
        mint_hosts: ['login.example.test'],
        mint_in_scope: true,
        before_fingerprint: 'aaaa1111',
        after_fingerprint: 'bbbb2222',
        detail: 'A refresh was performed: the flow was replayed, a DIFFERENT credential came back (aaaa1111 became bbbb2222), and the target answered differently with it than without it.',
      },
    });
  };

  await openTab('Investigate settings');
  await waitFor(() => expect(screen.getByText('Session renewal')).toBeInTheDocument());

  // Before: refused, and the action that would lift it is on screen beside the reason.
  expect(screen.getByLabelText('Renew the session automatically during a run')).toBeDisabled();
  fireEvent.click(screen.getByText('Test the renewal now'));

  await waitFor(() => expect(document.querySelector('[data-testid="refresh-proof-tok-1"]')).not.toBeNull());

  // The request asked for the proof, named the credential, and carried the document being edited.
  expect(sentBody.prove_refresh).toEqual({ token_id: 'tok-1' });
  expect(sentBody.settings).toBeTruthy();
  expect(sentBody.settings.pacing).toBeTruthy();

  // The outcome is the server sentence, verbatim, with the mint host named.
  const panel = document.querySelector('[data-testid="refresh-proof-tok-1"]');
  expect(panel.getAttribute('data-proof-code')).toBe('proven');
  expect(panel.textContent).toContain('aaaa1111 became bbbb2222');
  expect(panel.textContent).toContain('login.example.test');

  // And the control the server now permits is available, while the SWITCH IS STILL OFF: a proof
  // makes renewal available, it does not decide to use it.
  const toggle = screen.getByLabelText('Renew the session automatically during a run');
  expect(toggle).not.toBeDisabled();
  expect(toggle).not.toBeChecked();
});

test('a refusal to send is reported as a refusal and the control stays unavailable', async () => {
  settingsBody = renewalBody({
    ...GATE_UNPROVEN,
    options: [{ ...GATE_UNPROVEN.options[0], code: 'proof_stale' }],
  });
  putHandler = () => jsonResponse({
    ...renewalBody(GATE_UNPROVEN),
    saved: true,
    refresh_proof: {
      token_id: 'tok-1',
      code: 'mint_out_of_scope',
      attempted: false,
      proven: false,
      mint_hosts: ['sso.vendor.test'],
      mint_in_scope: false,
      detail: 'The linked auth flow "sso login" would send to sso.vendor.test, which is outside this engagement scope, so NOTHING WAS SENT.',
    },
  });

  await openTab('Investigate settings');
  await waitFor(() => expect(screen.getByText('Session renewal')).toBeInTheDocument());
  fireEvent.click(screen.getByText('Test the renewal again'));

  await waitFor(() => expect(document.querySelector('[data-testid="refresh-proof-tok-1"]')).not.toBeNull());
  const panel = document.querySelector('[data-testid="refresh-proof-tok-1"]');
  expect(panel.getAttribute('data-proof-code')).toBe('mint_out_of_scope');
  expect(panel.textContent).toContain('NOTHING WAS SENT');
  expect(panel.textContent).toContain('which is not in scope');
  expect(screen.getByLabelText('Renew the session automatically during a run')).toBeDisabled();
});

test('an ordinary save does not ask for a refresh proof', async () => {
  settingsBody = renewalBody(GATE_PROVEN, { enabled: false, token_id: '', interval_seconds: 0 });
  let sentBody = null;
  putHandler = (body) => {
    sentBody = body;
    return jsonResponse({ ...renewalBody(GATE_PROVEN), saved: true });
  };

  await openTab('Investigate settings');
  await waitFor(() => expect(screen.getByText('Session renewal')).toBeInTheDocument());
  fireEvent.click(screen.getByText('Save'));
  await waitFor(() => expect(sentBody).not.toBeNull());
  expect(sentBody.prove_refresh).toBeUndefined();
});

// ---------------------------------------------------------------------------------------------
// FAIL FIRST: round 13
// ---------------------------------------------------------------------------------------------
//
// Measured end to end by the round 12 verifier: pressing the button DOES perform the refresh, a
// different credential DOES come back and is stored, and the gate still refuses because nothing
// wrote ProvenAt. The sentence beside the button told the operator the opposite. A button
// description may say what pressing it DOES; it may not promise what the server will then decide.

test('FAILFIRST D: the prove button does not promise a proof this screen cannot record', () => {
  const base = GATE_UNPROVEN.options[0];
  ['never_proven', 'proof_stale', 'proof_broken'].forEach((code) => {
    const action = renewalProofAction({ ...base, usable: false, code });
    expect(action.what).toMatch(/Runs the recorded login/);
    expect(action.what).not.toMatch(/the proof is recorded and this control becomes available/);
    expect(action.what).not.toMatch(/proof is recorded/);
  });
});

test('FAILFIRST D2: an attempt that changed the credential without lifting the gate says so', async () => {
  settingsBody = renewalBody(GATE_UNPROVEN);
  putHandler = () => jsonResponse({
    // The gate comes back UNCHANGED: still refusing, still never_proven.
    ...renewalBody(GATE_UNPROVEN),
    saved: true,
    refresh_proof: {
      token_id: 'tok-1',
      code: 'not_proven',
      attempted: true,
      proven: false,
      mint_hosts: ['login.example.test'],
      mint_in_scope: true,
      before_fingerprint: 'aaaa1111',
      after_fingerprint: 'bbbb2222',
      detail: 'A refresh was performed: the flow was replayed and a DIFFERENT credential came back (aaaa1111 became bbbb2222).',
    },
  });

  await openTab('Investigate settings');
  await waitFor(() => expect(screen.getByText('Session renewal')).toBeInTheDocument());
  fireEvent.click(screen.getByText('Test the renewal now'));
  await waitFor(() => expect(document.querySelector('[data-testid="refresh-proof-tok-1"]')).not.toBeNull());

  const panel = document.querySelector('[data-testid="refresh-proof-tok-1"]');
  expect(panel.getAttribute('data-proof-code')).toBe('not_proven');
  // The screen must not leave the operator to work out that nothing changed.
  expect(panel.textContent).toMatch(/did not show that the new session works/);
  expect(screen.getByLabelText('Renew the session automatically during a run')).toBeDisabled();
});

test('the button says what it does and does not restate the refusal above it', () => {
  const action = renewalProofAction({ ...GATE_UNPROVEN.options[0], usable: false, code: 'never_proven' });
  // What pressing it does, and where the answer lands. Both are facts about this component.
  expect(action.what).toMatch(/Runs the recorded login/);
  expect(action.what).toMatch(/shows here if a new session came back that works/);

  // AND NOT A SECOND COPY OF THE SERVER'S SENTENCE. The gate's refusal is rendered verbatim a few
  // lines above this button and now names the Session Manager itself; saying it again here put the
  // same sentence on the screen twice.
  expect(action.what).not.toMatch(/Session Manager/);
});

test('a refresh that was performed and not proven does not open with the words of a success', () => {
  const notProven = renewalProofSentence({
    attempted: true,
    proven: false,
    code: 'not_honoured',
    detail: 'A DIFFERENT credential came back (aaaa1111 became bbbb2222), but the target did not honour it.',
  });
  expect(notProven.startsWith('The renewal works.')).toBe(false);
  expect(notProven).toContain('did not show that the new session works');
  expect(notProven).toContain('automatic renewal stays off');
  // The server's own detail is still there, verbatim and unedited.
  expect(notProven).toContain('did not honour it');
});

test('a gap of the app itself is not shown to the person who only configures a run', async () => {
  settingsBody = {
    ...SETTINGS_BODY,
    validation: { ...VALIDATION, isolation_checks_not_run: ['one', 'two'] },
  };
  await openTab('Investigate settings');
  await waitFor(() => expect(screen.getByText('NEWCLASS')).toBeInTheDocument());
  expect(screen.queryByText(/isolation checks/)).toBeNull();
});

test('the callback settings use the words of Settings and keep the saved values', async () => {
  await openTab('Investigate settings');
  const mode = await screen.findByLabelText('Type of callback server');
  expect(within(mode).getAllByRole('option').map((o) => [o.value, o.textContent])).toEqual([
    ['', 'None'],
    ['wildcard_dns', 'Host name (sees DNS and HTTP)'],
    ['http_path', 'Web address (sees HTTP only)'],
  ]);
  expect(screen.getByLabelText('Address of the callback server')).toBeInTheDocument();
  expect(screen.getByLabelText('Wait for callbacks (seconds)')).toHaveValue(60);
  expect(screen.queryByText(/collaborator server|Grace|Base host/)).toBeNull();
});
