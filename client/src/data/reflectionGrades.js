// The reflection probe vocabulary, in one place, because three surfaces show it.
//
// The probe sends a canary through every query parameter, path segment and fragment of a
// consolidated attack vector and records what came back. Its result is NOT a boolean. A flat
// "reflects / does not reflect" flag was rejected for a measured reason: on 2026-09-17,
// /api/v1/echo on the staging estate reflected an unencoded script payload completely raw, and the
// response was still pinned to application/json through Accept, ?format=, ?callback=, ?jsonp= and
// a .html suffix. A browser will not render that, so there is no proof of concept. A flat XSS
// label there sends the operator after a non-bug, which is why the grade combines WHAT SURVIVED
// with WHAT THE RESPONSE CLAIMED TO BE.
//
// The other half of the contract is that NOT KNOWING IS NOT CLEAN. blocked, error, needs_browser
// and not_probed are four different reasons the framework cannot answer the question, and none of
// them means the vector is safe. blocked in particular is a fact about the target worth seeing: a
// payload containing < is exactly what a WAF drops, so a well defended host that collapsed blocked
// into not_reflected would read as "nothing reflects anywhere", which is the silent-clean failure
// this codebase keeps meeting. Every helper below therefore keeps the four apart, and every badge
// carries a WORD as well as a colour.

// Ranked most interesting first. This is the same order the server uses to roll a vector's
// per-parameter probe rows up into its reflection_status column; it is restated here only so the
// client can rank a list it already holds without another round trip.
// is_credential and probe_refused are APPENDED after needs_browser rather than inserted above it,
// so every pre-existing pairwise comparison is byte-identical: nothing that outranked another status
// before outranks it differently now. They sit beside needs_browser because they are the same kind
// of thing, an unknown with a known next step that is not a retry, and above not_probed because a
// decision not to send is more informative than never having looked.
// "NOT ASKED" OUTRANKS "ASKED AND GOT NOTHING". Go's reflectionStatusRanking is the authority and
// this must stay byte-for-byte identical to it. Measured: a cookie vector carries 22.1 inputs and
// 1653 of 1655 cookie slots on the engaged estate are the session, so with not_reflected ranked
// higher a vector where 21 of 22 inputs were never sent took its headline from the one that was and
// summarised as not_reflected. A clean summary of a vector nobody tested.
// reflected_observed is the PASSIVE pass's verdict: a value the crawl really sent came back whole
// in the response the crawl really stored, so the input is echoed and no request was made to learn
// it. It sits above reflected_encoded because the two are an unknown and an answer: encoded is the
// application saying it escapes this input, observed is "this is echoed and nobody has tested the
// escaping", which is the one that still needs work doing to it. It grades as xss_unknown, never as
// a candidate, because the crawl almost never sends a character worth encoding.
export const REFLECTION_STATUS_RANK = [
  'reflected_raw',
  'reflected_in_location',
  'reflected_observed',
  'reflected_encoded',
  'blocked',
  'error',
  'is_credential',
  'probe_refused',
  'not_reflected',
  'needs_browser',
  'not_probed',
];

export const reflectionStatusRank = (status) => {
  const i = REFLECTION_STATUS_RANK.indexOf(String(status || 'not_probed'));
  // An unknown status sorts just above not_probed rather than below everything. A status this
  // build has not learned about yet is still news, and burying it would hide a server change.
  return i === -1 ? REFLECTION_STATUS_RANK.length - 1.5 : i;
};

// The most interesting status across a set, used where the client holds the per-parameter rows.
export const mostInterestingStatus = (statuses) => {
  const list = (statuses || []).filter(Boolean);
  if (!list.length) return 'not_probed';
  return list.slice().sort((a, b) => reflectionStatusRank(a) - reflectionStatusRank(b))[0];
};

// Whether a response type is one a browser will parse as markup.
//
// THE SERVER IS THE AUTHORITY ON THIS RULE. This is a byte-for-byte restatement of
// ReflectionContentTypeRenders in server/utils/reflectionProbe.go, kept here only so a list the
// client already holds can be graded without another round trip. When the server sends
// reflection_grade, that value wins (see vectorGrade below) and this is never consulted.
// If the two ever have to differ, Go changes first and this follows it.
//
// image/svg+xml is in the list on purpose: an SVG served at a top-level navigation executes its
// own script, so raw reflection into one is as deliverable as reflection into text/html.
//
// XML IS NOT. text/xml and application/xml render as a tree rather than as markup unless the
// document carries an XHTML namespace, so grading every XML response high would put a large number
// of ordinary API responses at the top of the list for a rendering path that usually is not there.
// This client graded them high until 2026-09-17 while the MCP layer graded them low, so "scan
// everything with the XSS label" selected a different set than the screen was showing.
//
// AN EMPTY CONTENT TYPE RENDERS. A response with no Content-Type is MIME sniffed, and a sniffed
// body that begins like markup is parsed as markup, so the reflections easiest to weaponise are
// exactly the ones a missing header would otherwise bury. The other direction costs one look at a
// row. Anything else unrecognised is treated as non-HTML, which downgrades to xss_candidate_low
// rather than to clean, so an unfamiliar type costs precision and never costs the finding.
export const isHtmlContentType = (contentType) => {
  const ct = String(contentType || '').toLowerCase().split(';')[0].trim();
  if (ct === '') return true;
  return ct === 'text/html' || ct === 'application/xhtml+xml' || ct === 'image/svg+xml';
};

// xss_candidate_chain sits between high and low, and it is a different fact from either. high is a
// raw reflection into a response that renders, at an input an attacker reaches with a LINK. chain is
// the same reflection at an input only the victim's own browser sets: a cookie, a header, a request
// body. low is a raw reflection with nowhere to render it.
//
// chain outranks low because the missing piece is smaller and the routes to it are enumerated: the
// framework's own manage_xss.rule names three (CRLF into Set-Cookie, a cookie write from a sibling
// subdomain the parent trusts, a cache that stores the payload and serves it to other users).
// Moving a content type, which is what low needs, has no such list, and on /api/v1/echo it could
// not be done at all.
export const GRADE_ORDER = [
  'xss_candidate_high',
  'xss_candidate_chain',
  'xss_candidate_low',
  'xss_candidate_none',
  'xss_unknown',
];

// Whether an ATTACKER can put a payload in this input by handing a victim a link.
//
// THE SERVER IS THE AUTHORITY: this restates ReflectionInsertionPointDeliverable in
// server/utils/reflectionProbe.go, which in turn implements the rule already shipped in
// manage_xss.rule. An unknown or missing insertion point counts as deliverable, matching the
// empty-content-type call: a row from an older build must not be demoted out of sight by a rule it
// predates.
export const isDeliverableInsertionPoint = (point) => {
  const p = String(point || '').trim().toLowerCase();
  return !(p === 'cookie' || p === 'header' || p === 'body');
};

// The grade is DERIVED, never stored twice. A second stored column drifts from the row it was
// derived from the first time anyone edits one of them by hand.
// SURVIVED MARKUP is the second axis, and Go is the authority on both.
//
// MEASURED 2026-09-17, first real run: 13 of 14 raw reflections survived ONLY the single quote. JSON
// escapes the double quote and the backslash and nothing else, so a single quote comes back from
// every JSON endpoint that echoes anything. Grading on "something survived" measures the response
// format, not the application. A lone quote on an HTML target would have graded HIGH.
//
// A quote still matters for breaking out of an attribute or a JS string, which is why it stays in
// the survived list. It just is not, alone, evidence that a tag can be opened.
//
// null or undefined means nobody recorded it, and that is treated as markup for the same reason an
// empty content type is treated as rendering: hiding a real candidate costs more than one look.
export const survivedMarkup = (survived) => {
  if (survived === null || survived === undefined) return true;
  if (!Array.isArray(survived)) return true;
  return survived.some((c) => typeof c === 'string' && c.includes('<'));
};

export const reflectionGrade = (status, contentType, survived, insertionPoint) => {
  switch (String(status || 'not_probed')) {
    case 'reflected_raw':
      if (!isHtmlContentType(contentType) || !survivedMarkup(survived)) return 'xss_candidate_low';
      // It renders and markup survived, so the only question left is who can put the payload there.
      return isDeliverableInsertionPoint(insertionPoint)
        ? 'xss_candidate_high' : 'xss_candidate_chain';
    // A passive echo is a visible candidate, not an unknown. Low rather than unknown because
    // unknown does not count toward the card's glow, which hid the genuine body echoes the passive
    // pass exists to find. Go's XSSCandidateGrade is the authority.
    case 'reflected_observed':
      return 'xss_candidate_low';
    case 'reflected_encoded':
    case 'not_reflected':
      return 'xss_candidate_none';
    default:
      // blocked, error, needs_browser, not_probed and anything newer than this build.
      return 'xss_unknown';
  }
};

// The same derivation for a vector row as the list endpoints serve it.
//
// THE SERVER'S GRADE WINS, and it is not a theoretical path any more: /selection and the vector
// list both send reflection_grade on every item, computed once by XSSCandidateGrade in Go. The
// local derivation below is the fallback for an api container that predates the field, and it is
// written to agree with Go rather than to have an opinion of its own.
//
// A value this build cannot rank is ignored rather than passed through: an unknown grade would sort
// last, fall out of every grade filter and take its row with it, which is the silent drop this file
// exists to prevent.
export const vectorGrade = (v) => {
  if (!v) return 'xss_unknown';
  if (v.reflection_grade && GRADE_ORDER.includes(v.reflection_grade)) return v.reflection_grade;
  return reflectionGrade(v.reflection_status, v.reflection_content_type, v.reflection_survived,
    v.insertion_point);
};

// A PROBE ROW READ AS A VECTOR, in one place, because two screens render the same rows.
//
// It lives here rather than beside either of them because the call site that built this object by
// hand is exactly the defect: the vector list's table passed status and content type only, so
// vectorGrade() found no server grade and re-derived one from two of the four fields it needs.
// survivedMarkup(undefined) and isDeliverableInsertionPoint(undefined) both answer yes by design,
// so every raw reflection into an HTML or empty content type wore XSS High, including the rows the
// server had graded low or chain. The results panel showed the server's grade for the same input
// and the two tables disagreed. Anything rendering a probe row goes through here.
export const probeAsVector = (p) => ({
  reflection_status: (p && p.status) || 'not_probed',
  reflection_grade: p && p.grade,
  reflection_content_type: p && p.content_type,
  reflection_survived: p && p.survived,
  insertion_point: p && p.insertion_point,
});

export const vectorReflectionStatus = (v) => String((v && v.reflection_status) || 'not_probed');

// One entry per status and not per grade, because the grade puts several unknowns together and the
// reader has to know which one it is.
//
// `tone` is a tone of the quiet tag: warning for the one that needs a look, quiet for a clean answer,
// neutral for everything else. An unknown is never quiet: it must not look clean.
export const REFLECTION_BADGE = {
  reflected_raw_html: {
    label: 'XSS high',
    tone: 'warning',
    why: 'The test text came back unchanged in an HTML page, with angle brackets or quotes. A browser would run it, so try a payload here first.',
  },
  reflected_raw_chain: {
    label: 'Needs a chain',
    tone: 'neutral',
    why: 'The test text came back unchanged in an HTML page, but this input is a cookie, a header or a request body. '
      + 'An attacker needs a second weakness to set it in the browser of a victim, for example header injection, '
      + 'a cookie set by a sibling subdomain, or a cache that stores the page.',
  },
  reflected_raw_other: {
    label: 'XSS low',
    tone: 'neutral',
    why: 'The test text came back unchanged, but not in an HTML page, for example in JSON or plain text. A browser does not run it there.',
  },
  reflected_observed: {
    label: 'Echoed',
    tone: 'neutral',
    why: 'In the recorded traffic, the response contained the value of this input. Nothing was sent for this. '
      + 'It is not known yet if special characters come back unchanged. Probe this input to find out.',
  },
  reflected_in_location: {
    label: 'In the redirect',
    tone: 'neutral',
    why: 'The page redirects to an address that starts with the test text, so this input decides where the browser goes. Worth a look as an open redirect.',
  },
  reflected_encoded: {
    label: 'Encoded',
    tone: 'quiet',
    why: 'The test text came back, but every special character was encoded or removed.',
  },
  not_reflected: {
    label: 'No reflection',
    tone: 'quiet',
    why: 'The test text did not come back in the response.',
  },
  blocked: {
    label: 'Blocked',
    tone: 'neutral',
    why: 'The target refused the test request, for example with 403 or 429, or through its firewall. It is not known if this input comes back, so this is not a clean result.',
  },
  error: {
    label: 'Probe failed',
    tone: 'neutral',
    why: 'The test request got no answer, for example because of a timeout, DNS or TLS. This is not a clean result. Probe again.',
  },
  needs_browser: {
    label: 'Needs a browser',
    tone: 'neutral',
    why: 'The part of the address after # never leaves the browser, so a request cannot test it. Use domdig for this input.',
  },
  is_credential: {
    label: 'Is the credential',
    tone: 'neutral',
    why: 'This input is the sign-in itself, for example the Authorization header or the session cookie. '
      + 'A test would end the session. No request was sent, so this is not a clean result.',
  },
  probe_refused: {
    label: 'Not sent',
    tone: 'neutral',
    why: 'No request was sent, because it could change data or because the scan sets this header itself. '
      + 'The details of the row say which. This is not a clean result.',
  },
  not_probed: {
    label: 'Not probed',
    tone: 'neutral',
    why: 'This input was not tested yet.',
  },
};

export const reflectionBadge = (v) => {
  const status = vectorReflectionStatus(v);
  if (status === 'reflected_raw') {
    const grade = vectorGrade(v);
    if (grade === 'xss_candidate_high') return REFLECTION_BADGE.reflected_raw_html;
    if (grade === 'xss_candidate_chain') return REFLECTION_BADGE.reflected_raw_chain;
    return REFLECTION_BADGE.reflected_raw_other;
  }
  return REFLECTION_BADGE[status] || REFLECTION_BADGE.not_probed;
};

// What each grade is called where a COUNT of it is shown rather than one row's badge.
export const GRADE_LABEL = {
  xss_candidate_high: 'XSS high',
  xss_candidate_chain: 'Needs a chain',
  xss_candidate_low: 'XSS low',
  xss_candidate_none: 'No candidate',
  xss_unknown: 'Unknown',
};

// Sorting a vector list so the reflecting ones float to the top. Ties keep the caller's order,
// which is the server's order, so a re-sort does not shuffle rows the operator was reading.
export const byReflectionInterest = (a, b) => {
  const ra = reflectionStatusRank(vectorReflectionStatus(a));
  const rb = reflectionStatusRank(vectorReflectionStatus(b));
  if (ra !== rb) return ra - rb;
  // Both raw: HTML first. Two rows with the same status are otherwise left alone.
  const ga = vectorGrade(a) === 'xss_candidate_high' ? 0 : 1;
  const gb = vectorGrade(b) === 'xss_candidate_high' ? 0 : 1;
  return ga - gb;
};

// The two grades the "select only the reflecting vectors" action means. xss_candidate_low is
// included: it is a real reflection, and a tool that can move the content type is exactly what the
// operator is about to run. Excluding it would quietly drop the /api/v1/echo shape of finding from
// the selection.
// xss_candidate_chain is included, and deliberately: the framework's own rule says to KEEP SCANNING
// cookie and header vectors, since those chains are what turn them into findings. Excluding them
// from "select the reflecting vectors" would deselect the exact rows the rule says to keep.
export const REFLECTING_GRADES = ['xss_candidate_high', 'xss_candidate_chain', 'xss_candidate_low'];

export const isReflecting = (v) => REFLECTING_GRADES.includes(vectorGrade(v));

// Grade counts for a list the client already holds, in a fixed key order so a zero renders as a
// zero instead of vanishing from the row.
export const gradeCounts = (vectors) => {
  const out = {
    xss_candidate_high: 0, xss_candidate_chain: 0, xss_candidate_low: 0,
    xss_candidate_none: 0, xss_unknown: 0,
  };
  (vectors || []).forEach((v) => {
    const g = vectorGrade(v);
    out[g] = (out[g] || 0) + 1;
  });
  return out;
};

// Status counts, kept separate from grade counts because the card shows both: the grade says what
// to do next, the status says why the framework believes it.
export const statusCounts = (vectors) => {
  const out = {};
  REFLECTION_STATUS_RANK.forEach((s) => { out[s] = 0; });
  (vectors || []).forEach((v) => {
    const s = vectorReflectionStatus(v);
    out[s] = (out[s] || 0) + 1;
  });
  return out;
};

// The filter vocabulary shared by the vector list and the tool config modal, so the two screens
// offer the same choices in the same words. "Reflecting" is first because it is the reason the
// operator opened the filter.
export const REFLECTION_FILTERS = [
  { key: 'reflecting', label: 'Comes back unchanged', match: (v) => isReflecting(v) },
  { key: 'xss_candidate_high', label: 'XSS high', match: (v) => vectorGrade(v) === 'xss_candidate_high' },
  { key: 'xss_candidate_chain', label: 'Needs a chain', match: (v) => vectorGrade(v) === 'xss_candidate_chain' },
  { key: 'xss_candidate_low', label: 'XSS low', match: (v) => vectorGrade(v) === 'xss_candidate_low' },
  { key: 'xss_candidate_none', label: 'No candidate', match: (v) => vectorGrade(v) === 'xss_candidate_none' },
  // Split out of the unknown bucket deliberately: an operator who wants to know what the target
  // refused cannot find it if blocked is buried under "Unknown".
  { key: 'blocked', label: 'Blocked', match: (v) => vectorReflectionStatus(v) === 'blocked' },
  { key: 'needs_browser', label: 'Needs a browser', match: (v) => vectorReflectionStatus(v) === 'needs_browser' },
  { key: 'error', label: 'Probe failed', match: (v) => vectorReflectionStatus(v) === 'error' },
  // Split out of Unknown for the same reason blocked is: 749 of this target's inputs are the
  // credential, and an operator who cannot see that number reads them as coverage.
  { key: 'is_credential', label: 'Is the credential', match: (v) => vectorReflectionStatus(v) === 'is_credential' },
  { key: 'probe_refused', label: 'Not sent', match: (v) => vectorReflectionStatus(v) === 'probe_refused' },
  { key: 'not_probed', label: 'Not probed', match: (v) => vectorReflectionStatus(v) === 'not_probed' },
];

export const matchesReflectionFilter = (v, key) => {
  if (!key) return true;
  const f = REFLECTION_FILTERS.find((x) => x.key === key);
  return f ? f.match(v) : true;
};
