package utils

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// The open redirect and SSRF section runs as a chain: REcollapse builds a payload list out of the
// operator's webhook, the scanner fires it at every eligible vector, and SSRFmap pivots whatever was
// confirmed. Each link fails silently when it is wrong, so each one is asserted.

func webhookSection() map[string]any {
	return map[string]any{
		"listeningWebhookURL": "https://webhook.example/abc",
		"resultsWebhookURL":   "https://webhook.example/token/abc/requests",
	}
}

// REcollapse mutates a seed carrying a PLACEHOLDER, not a finished token. It runs once per scan and
// the scanner runs once per vector, so a token baked in here would be identical on every vector and
// a callback could not be attributed to any of them.
func TestREcollapseSeedCarriesTheTokenPlaceholder(t *testing.T) {
	v := VectorInput{
		Method: "GET", Scheme: "https", Domain: "x.example.com", Path: "/r",
		InsertionPoint: "query", Parameters: []string{"url"}, Section: webhookSection(),
	}
	args, _ := ComposeREcollapse(v, map[string]any{}, "/tmp/rep")
	seed := args[len(args)-1]

	if !strings.Contains(seed, vectorTokenPlaceholder) {
		t.Fatalf("the seed must carry the placeholder so a per-vector token can be substituted: %q", seed)
	}
	if !strings.HasPrefix(seed, "https://webhook.example/") {
		t.Errorf("the seed must be built from the configured webhook: %q", seed)
	}
}

// Without a webhook there is nothing to point payloads at, and a scan that ran anyway would prove
// only that an empty string is not an SSRF.
func TestSectionToolsRefuseWithoutAWebhook(t *testing.T) {
	v := VectorInput{
		Method: "GET", Scheme: "https", Domain: "x.example.com", Path: "/r",
		InsertionPoint: "query", Parameters: []string{"url"}, Section: map[string]any{},
	}
	// REcollapse still refuses: it builds its payloads out of the webhook, so without one there is
	// nothing to send.
	args, warnings := ComposeREcollapse(v, map[string]any{}, "/tmp/rep")
	if args != nil {
		t.Error("recollapse must refuse to run with no webhook configured")
	}
	if len(warnings) == 0 || !strings.Contains(strings.ToLower(warnings[0]), "webhook") {
		t.Errorf("recollapse must say the webhook is missing, got %v", warnings)
	}

	// NUCLEI MUST NOT. It runs stock upstream templates and never sees the webhook, and gating it on
	// one meant a target with no webhook got nothing from this section at all, including the
	// response-based checks that prove themselves and never call anybody.
	nucleiArgs, _ := ComposeNucleiDast(v, map[string]any{}, "/tmp/rep")
	if nucleiArgs == nil {
		t.Fatal("nuclei must run without a webhook: it does not use one")
	}
	if !argsContain(nucleiArgs, "-dast") {
		t.Errorf("nuclei must still be composed in DAST mode: %v", nucleiArgs)
	}

	// The eligibility report says so too, rather than showing a count nobody can act on.
	tool, _ := VectorToolByKey("recollapse")
	rows := []vectorRow{{ID: "v1", InsertionPoint: "query", Method: "GET", Parameters: []string{"url"}}}
	report := BuildVectorEligibility(tool, rows, map[string]any{}, nil, map[string]any{})
	if report.Eligible != 0 {
		t.Error("with no webhook configured nothing in this section is eligible")
	}
	// The reason has to point at where the field now IS. There is no section-wide button any more.
	if !strings.Contains(report.Vectors[0].Reason, "the Webhook section on REcollapse's Options tab, or in "+
		"Settings, OOB and webhooks") || strings.Contains(report.Vectors[0].Reason, "Webhook tab") {
		t.Errorf("the reason must point at the two places that fix it: %q", report.Vectors[0].Reason)
	}
	if strings.Contains(report.Vectors[0].Reason, "Configure Webhook") {
		t.Errorf("the reason still names a button that no longer exists: %q", report.Vectors[0].Reason)
	}

	configured := BuildVectorEligibility(tool, rows, map[string]any{}, nil, webhookSection())
	if configured.Eligible != 1 {
		t.Error("once the webhook is configured the vector becomes eligible")
	}
}

// The scanner is ALWAYS driven from a raw request. Measured: given a URL nuclei fuzzes the query
// string alone even when the template declares every part; given the request it also fuzzes the
// body, the headers and the cookies.
func TestNucleiIsAlwaysDrivenFromARawRequest(t *testing.T) {
	for _, point := range []string{"query", "body", "header", "cookie"} {
		v := VectorInput{
			Method: "GET", Scheme: "https", Domain: "x.example.com", Path: "/f",
			InsertionPoint: point, Parameters: []string{"url"}, Section: webhookSection(),
		}
		args, _ := ComposeNucleiDast(v, map[string]any{}, "/tmp/rep")
		if !argsContainPair(args, "-im", "jsonl") || !argsContainPair(args, "-l", "/tmp/rep.in.jsonl") {
			t.Errorf("%s vector must be driven from the raw request: %v", point, args)
		}
		if argsContain(args, "-u") {
			t.Errorf("%s vector was passed as a URL, which fuzzes only the query string", point)
		}
	}
}

// Two different vectors, or the same vector in two scans, must never share a token.
func TestTokensAreUniquePerVectorAndScan(t *testing.T) {
	a := vectorToken("11111111-2222-3333-4444-555555555555", "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee")
	b := vectorToken("11111111-2222-3333-4444-555555555555", "ffffffff-bbbb-cccc-dddd-eeeeeeeeeeee")
	c := vectorToken("99999999-2222-3333-4444-555555555555", "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee")

	if a == b {
		t.Error("two vectors in one scan share a token, so a callback cannot be attributed")
	}
	if a == c {
		t.Error("the same vector in two scans shares a token, so an old callback would read as new")
	}
	if strings.Contains(a, "-") {
		t.Errorf("a token has to survive being put in a URL path: %q", a)
	}
}

// A webhook on localhost is the mistake worth catching at save time: the request that proves an SSRF
// is made BY THE TARGET, so a local address is never called and the scan reports nothing found.
func TestWebhookValidationRejectsWhatCannotWork(t *testing.T) {
	problems := validateSectionWebhook(map[string]any{
		"listeningWebhookURL": "http://127.0.0.1:9000/hook",
		"resultsWebhookURL":   "https://webhook.example/token/abc/requests",
	})
	if len(problems) == 0 {
		t.Fatal("a localhost listening URL must be refused")
	}
	if !strings.Contains(strings.Join(problems, " "), "target cannot reach") {
		t.Errorf("the refusal must explain why, got %v", problems)
	}

	if problems := validateSectionWebhook(map[string]any{
		"listeningWebhookURL": "webhook.example/abc",
	}); len(problems) == 0 {
		t.Error("a URL with no scheme must be refused")
	}
	if problems := validateSectionWebhook(webhookSection()); len(problems) != 0 {
		t.Errorf("a valid pair must be accepted, got %v", problems)
	}
	if sectionWebhookConfigured(map[string]any{"listeningWebhookURL": "https://a.example/x"}) {
		t.Error("one half of the pair is not a configured webhook")
	}
	if !sectionWebhookConfigured(webhookSection()) {
		t.Error("both halves present is a configured webhook")
	}
}

// nuclei reaches four of the five insertion points. Path is refused with the measured reason.
func TestNucleiReachesFourInsertionPoints(t *testing.T) {
	tool, ok := VectorToolByKey("nuclei-dast")
	if !ok {
		t.Fatal("nuclei-dast is not registered")
	}
	for _, point := range []string{"query", "body", "header", "cookie"} {
		if !VectorToolCanReach(tool, point) {
			t.Errorf("nuclei was measured to fuzz %s from a raw request", point)
		}
	}
	if VectorToolCanReach(tool, "path") {
		t.Error("nuclei does not fuzz a path segment, so claiming it would report clean for 11 vectors")
	}
	if !strings.Contains(tool.SkipReason("path"), "does not fuzz a path segment") {
		t.Errorf("a skipped path vector must carry the measured reason: %q", tool.SkipReason("path"))
	}
}

// SSRFmap exploits what was already confirmed, so it stays gated on a finding.
func TestSSRFmapStaysGatedOnAFinding(t *testing.T) {
	tool, _ := VectorToolByKey("ssrfmap")
	if tool.RequiresFinding != "redirect-ssrf" {
		t.Errorf("SSRFmap has no detection step and must be gated on a finding, got %q",
			tool.RequiresFinding)
	}

	rows := []vectorRow{{ID: "v1", InsertionPoint: "query", Method: "GET", Parameters: []string{"url"}}}
	blocked := BuildVectorEligibility(tool, rows, map[string]any{}, nil, webhookSection())
	if blocked.Eligible != 0 {
		t.Error("with nothing found yet SSRFmap must have no eligible vectors")
	}
	unlocked := BuildVectorEligibility(tool, rows, map[string]any{}, map[string]bool{"v1": true},
		webhookSection())
	if unlocked.Eligible != 1 {
		t.Error("once something is found the vector becomes eligible")
	}
}

// The default is portscan alone. Every other module talks to an internal service on someone else's
// network.
func TestSSRFmapDefaultsToPortscanAndSaysSo(t *testing.T) {
	v := VectorInput{Method: "GET", Scheme: "https", Domain: "x.example.com", Path: "/fetch",
		InsertionPoint: "query", Parameters: []string{"url"}, Section: webhookSection()}

	args, warnings := ComposeSSRFmap(v, map[string]any{}, "/tmp/rep")
	if !argsContainPair(args, "-m", "portscan") {
		t.Fatalf("the default module set must be portscan alone: %v", args)
	}
	if len(warnings) == 0 {
		t.Error("choosing a default module set on the operator's behalf must be reported")
	}
	if !argsContainPair(args, "-r", "/tmp/rep.req") || !argsContainPair(args, "-p", "url") {
		t.Errorf("both -r and -p are mandatory for SSRFmap: %v", args)
	}

	chosen, _ := ComposeSSRFmap(v, map[string]any{"modules": "readfiles"}, "/tmp/rep")
	if argsContainPair(chosen, "-m", "portscan") {
		t.Error("the operator's module choice was overridden with the default")
	}
}

func TestSSRFmapShellOptionsAreNotSettable(t *testing.T) {
	tool, _ := VectorToolByKey("ssrfmap")
	for _, flag := range []string{"-l", "--lhost", "--lport", "-r", "-p"} {
		if _, owned := tool.OwnedFlags[flag]; !owned {
			t.Errorf("SSRFmap %s must be framework owned", flag)
		}
	}
	for key, meta := range tool.Options {
		if meta.Flag == "-l" || meta.Flag == "--lhost" || meta.Flag == "--lport" {
			t.Errorf("%s (%s) starts a reverse shell handler and must not be settable", key, meta.Flag)
		}
	}
}

// The record nuclei fuzzes is proxify-shaped, and the RAW REQUEST inside it is what carries the
// headers and cookies. That is the whole reason this section reaches four points instead of one.
func TestNucleiRecordCarriesTheRawRequest(t *testing.T) {
	v := VectorInput{
		Method: "GET", Scheme: "https", Domain: "x.example.com", Path: "/f",
		InsertionPoint:     "header",
		Parameters:         []string{"X-Url"},
		RawRequestOverride: "GET /f HTTP/1.1\r\nHost: x.example.com\r\nX-Url: http://a/\r\n\r\n",
		Section:            webhookSection(),
	}
	record, err := NucleiBodyRecord(v)
	if err != nil {
		t.Fatalf("building the record failed: %v", err)
	}
	for _, want := range []string{`"raw"`, `"body"`, `"header"`, `"endpoint"`, `X-Url: http://a/`} {
		if !strings.Contains(record, want) {
			t.Errorf("the record is missing %s: %s", want, record)
		}
	}
}

// The two SSRF kinds mean different things and must not be flattened.
func TestSSRFKindsDistinguishResponseFromBlind(t *testing.T) {
	kind, confidence := redirectKindFor("response-ssrf")
	if kind != "ssrf" || !strings.Contains(confidence, "no callback server") {
		t.Errorf("a response-based SSRF is complete on its own: %q %q", kind, confidence)
	}
	if _, c := redirectKindFor("open-redirect"); !strings.Contains(c, "Location header") {
		t.Errorf("an open redirect finding should say what proved it: %q", c)
	}
}

// SSRFmap writes progress and results to the same stream and the progress is nearly all of it.
func TestSSRFmapParserIgnoresProgressChatter(t *testing.T) {
	row := vectorRow{ID: "v1", InsertionPoint: "query", Method: "GET", Parameters: []string{"url"}}
	stdout := "[INFO]:Module 'portscan' launched !\n" +
		"\t[14:48:45] Checking port n°80                    \t[14:48:45] Checking port n°23\n" +
		"\t[14:48:46] IP:127.0.0.1   , Found open      port n°8000\n"
	findings := parseSSRFmapOutput(stdout, "", row)

	if len(findings) != 1 {
		t.Fatalf("only the result line is a finding, got %d", len(findings))
	}
	if !strings.Contains(findings[0].Evidence, "8000") {
		t.Errorf("the open port was not captured: %q", findings[0].Evidence)
	}
}

func TestWebhookHostExtraction(t *testing.T) {
	for raw, want := range map[string]string{
		"https://webhook.site/66aa3ab4-5ce0-41c8-94e2-82f5b8986118": "webhook.site",
		"http://Example.COM:8080/path":                              "example.com",
		"":                                                          "",
		"not a url":                                                 "",
	} {
		if got := webhookHost(raw); got != want {
			t.Errorf("webhookHost(%q) = %q, want %q", raw, got, want)
		}
	}
}

// The Show matcher status setting (-ms) makes nuclei emit a jsonl line for EVERY probe, including
// every one that matched nothing. Those lines carry a template id like any other, so the parser
// turned each into a high severity finding: a 53 vector run against ginandjuice.shop produced 53,
// all with an empty parameter, URL and payload, because a non-match has none of those to report.
func TestANucleiNonMatchIsNotAFinding(t *testing.T) {
	report := strings.Join([]string{
		`{"template-id":"framework-redirect-ssrf","type":"http","matcher-status":false,` +
			`"info":{"name":"Framework open redirect and SSRF sweep","severity":"high"}}`,
		`{"template-id":"framework-redirect-ssrf","type":"http","matcher-status":false,` +
			`"info":{"name":"Framework open redirect and SSRF sweep","severity":"high"}}`,
	}, "\n")

	if got := parseNucleiDastReport("", report, vectorRow{InsertionPoint: "query"}); len(got) != 0 {
		t.Errorf("a probe that matched nothing was reported as %d finding(s): %+v", len(got), got)
	}
}

// A real match must still come through, whether or not -ms is set. With -ms it carries
// matcher-status true; without it the field is absent entirely, and absent must not read as false or
// every ordinary run would report nothing at all.
func TestARealNucleiMatchSurvivesWithAndWithoutMatcherStatus(t *testing.T) {
	for name, line := range map[string]string{
		"with -ms": `{"template-id":"open-redirect","type":"http","matcher-status":true,` +
			`"matcher-name":"open-redirect","matched-at":"https://ginandjuice.shop/blog?back=x",` +
			`"fuzzing_parameter":"back","fuzzing_position":"query","fuzzing_method":"GET",` +
			`"info":{"name":"Open redirect","severity":"high"}}`,
		"without -ms": `{"template-id":"open-redirect","type":"http",` +
			`"matched-at":"https://ginandjuice.shop/blog?back=x",` +
			`"fuzzing_parameter":"back","fuzzing_position":"query","fuzzing_method":"GET",` +
			`"info":{"name":"Open redirect","severity":"high"}}`,
	} {
		got := parseNucleiDastReport("", line, vectorRow{InsertionPoint: "query"})
		if len(got) != 1 {
			t.Errorf("%s: expected the match to be kept, got %d findings", name, len(got))
			continue
		}
		if got[0].Param != "back" {
			t.Errorf("%s: the fuzzed parameter was lost: %+v", name, got[0])
		}
	}
}

// An out-of-band section decides "did the target call out" by substring-searching the inbox body for
// the vector's token. That makes ANY non-2xx answer from the results URL dangerous, because the
// search then runs over the wrong bytes and finds nothing, which is indistinguishable from a target
// that never called out.
//
// The specific case, measured against a private webhook.site token: GET /token/{id}/requests answers
// 302 to https://webhook.site/login, both with no auth header and with a wrong one. Go's default
// client FOLLOWS that redirect and hands back a perfectly good 200 login page, so the old
// `StatusCode >= 400` check passed and the section reported no callbacks.
func TestAnAuthRedirectOnTheResultsURLIsAnErrorNotAnEmptyInbox(t *testing.T) {
	login := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// A believable login page: 200, and it obviously contains no vector tokens.
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("<html><body>Please sign in</body></html>"))
	}))
	defer login.Close()

	inbox := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, login.URL+"/login", http.StatusFound)
	}))
	defer inbox.Close()

	_, err := CheckWebhookResults(context.Background(),
		map[string]any{"resultsWebhookURL": inbox.URL + "/token/abc/requests"},
		map[string]string{"rs0nTOKEN": "vector-1"})

	if err == nil {
		t.Fatal("an authentication redirect was reported as an inbox with no callbacks in it, which " +
			"is how a real SSRF gets recorded as clean")
	}
	for _, want := range []string{"302", "private", "Api-Key"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("the error must tell the operator how to fix it; %q is missing from: %s", want, err)
		}
	}
}

// The counterpart: a real inbox must still be read, and a token present in it must still be found.
func TestARealInboxIsStillReadAndItsTokensFound(t *testing.T) {
	inbox := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get("Api-Key"); got != "secret-key" {
			t.Errorf("the results auth header was not sent, got %q", got)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"data":[{"url":"https://webhook.site/rs0n/rs0nTOKEN?x=1"}]}`))
	}))
	defer inbox.Close()

	hits, err := CheckWebhookResults(context.Background(), map[string]any{
		"resultsWebhookURL": inbox.URL + "/token/abc/requests",
		"resultsAuthHeader": "Api-Key: secret-key",
	}, map[string]string{"rs0nTOKEN": "vector-1", "rs0nMISSING": "vector-2"})

	if err != nil {
		t.Fatalf("a healthy inbox must be readable: %v", err)
	}
	if len(hits) != 1 || hits[0].Token != "rs0nTOKEN" {
		t.Errorf("expected exactly the token that appears in the inbox, got %+v", hits)
	}
}

// A deselected vector must be reported as skipped WITH THE OPERATOR'S REASON, not silently dropped
// and not masked by a capability reason.
//
// The masking case is the one that matters: when a vector is both switched off AND unreachable by
// the tool, showing the capability reason would send the operator hunting for a deselection that did
// save. The selection is the decisive fact and states itself first.
func TestDeselectedVectorIsSkippedWithTheOperatorReason(t *testing.T) {
	tool, ok := VectorToolByKey("nuclei-dast")
	if !ok {
		t.Skip("nuclei-dast is not registered in this build")
	}
	rows := []vectorRow{
		{ID: "v1", Method: "GET", Scheme: "https", Domain: "t.example", Path: "/a", InsertionPoint: "query"},
		{ID: "v2", Method: "GET", Scheme: "https", Domain: "t.example", Path: "/b", InsertionPoint: "query"},
	}

	// Nothing deselected: both eligible, which is the pre-existing behaviour a nil map must preserve.
	base := BuildVectorEligibilityFor(tool, rows, map[string]any{}, nil, map[string]any{}, nil)
	if base.Eligible != 2 {
		t.Fatalf("with no selection stored both vectors should be eligible, got %d", base.Eligible)
	}

	got := BuildVectorEligibilityFor(tool, rows, map[string]any{}, nil, map[string]any{},
		map[string]bool{"v1": true})
	if got.Eligible != 1 {
		t.Errorf("deselecting one vector should leave 1 eligible, got %d", got.Eligible)
	}
	for _, v := range got.Vectors {
		if v.VectorID == "v1" {
			if v.Eligible {
				t.Error("v1 was deselected but came back eligible")
			}
			if !strings.Contains(v.Reason, "turned this vector off") {
				t.Errorf("v1 should say it was deselected, got %q", v.Reason)
			}
		}
		if v.VectorID == "v2" && !v.Eligible {
			t.Errorf("v2 was not deselected but is ineligible: %s", v.Reason)
		}
	}
}

// The old entry point must keep behaving exactly as it did, because three call sites and every
// existing test use it and a silent change there would alter what scans send.
func TestBuildVectorEligibilityUnchangedWithoutSelection(t *testing.T) {
	tool, ok := VectorToolByKey("nuclei-dast")
	if !ok {
		t.Skip("nuclei-dast is not registered in this build")
	}
	rows := []vectorRow{{ID: "v1", Method: "GET", Scheme: "https", Domain: "t.example",
		Path: "/a", InsertionPoint: "query"}}
	old := BuildVectorEligibility(tool, rows, map[string]any{}, nil, map[string]any{})
	new := BuildVectorEligibilityFor(tool, rows, map[string]any{}, nil, map[string]any{}, nil)
	if old.Eligible != new.Eligible {
		t.Errorf("the two entry points disagree: %d vs %d", old.Eligible, new.Eligible)
	}
}

// The classifier that decides SSRFmap's escalation: every signal this section writes for a
// server-side fetch is fetch-class; an open redirect and an empty shape are not.
func TestSSRFFindingFetchClassification(t *testing.T) {
	fetch := []struct{ kind, inject, detection string }{
		{"ssrf", "local-file-read", "framework SSRF probe (local-file-read)"},
		{"ssrf", "cloud-metadata", "framework SSRF probe (cloud-metadata)"},
		{"ssrf", "internal-service", "framework SSRF probe (internal-service)"},
		{"blind-ssrf", "", "out-of-band callback"},
		{"ssrf", "response-ssrf", "nuclei response-ssrf (query)"},
		{"blind-ssrf", "blind-ssrf", "nuclei blind-ssrf (query)"},
	}
	for _, f := range fetch {
		if !ssrfFindingIsFetchClass(f.kind, f.inject, f.detection) {
			t.Errorf("%+v should be fetch-class", f)
		}
	}
	notFetch := []struct{ kind, inject, detection string }{
		{"open-redirect", "open-redirect", "framework SSRF probe (open-redirect)"},
		{"open-redirect", "open-redirect-bypass", "nuclei open-redirect-bypass (query)"},
		{"", "", ""},
	}
	for _, f := range notFetch {
		if ssrfFindingIsFetchClass(f.kind, f.inject, f.detection) {
			t.Errorf("%+v must not be fetch-class", f)
		}
	}
}

// A confirmed fetch escalates SSRFmap to the cloud readers; an open redirect does not; an explicit
// operator module choice always wins.
func TestSSRFmapEscalatesOnAFetchFinding(t *testing.T) {
	base := VectorInput{Method: "GET", Scheme: "https", Domain: "x.example.com", Path: "/fetch",
		InsertionPoint: "query", Parameters: []string{"url"}, Section: webhookSection()}

	fetch := base
	fetch.SSRFFetchConfirmed = true
	args, warnings := ComposeSSRFmap(fetch, map[string]any{}, "/tmp/rep")
	if !argsContainPair(args, "-m", ssrfmapFetchModules) {
		t.Fatalf("a confirmed fetch must escalate to %q: %v", ssrfmapFetchModules, args)
	}
	if argsContainPair(args, "-m", "portscan") {
		t.Errorf("a confirmed fetch must not also default to portscan: %v", args)
	}
	if len(warnings) == 0 {
		t.Error("escalating the module set on the operator's behalf must be reported")
	}

	redirectOnly := base // SSRFFetchConfirmed stays false
	ra, _ := ComposeSSRFmap(redirectOnly, map[string]any{}, "/tmp/rep")
	if !argsContainPair(ra, "-m", "portscan") {
		t.Errorf("an open-redirect-only finding must stay on portscan: %v", ra)
	}
	if argsContainPair(ra, "-m", ssrfmapFetchModules) {
		t.Errorf("an open-redirect-only finding must never reach the cloud readers: %v", ra)
	}

	chosen, _ := ComposeSSRFmap(fetch, map[string]any{"modules": "readfiles"}, "/tmp/rep")
	if argsContainPair(chosen, "-m", "portscan") || argsContainPair(chosen, "-m", ssrfmapFetchModules) {
		t.Errorf("the operator's explicit module choice was overridden: %v", chosen)
	}
}

// SSRFmap and nuclei only change what is already in the request they are given. A header or cookie that
// is missing from it was never tested, and the vector was stored as clean.
func TestTheRequestCarriesTheParameterUnderTest(t *testing.T) {
	base := VectorInput{Method: "GET", Scheme: "http", Domain: "x.example.com", Path: "/f"}
	for name, c := range map[string]struct {
		point, param, recorded, want, wantParam string
	}{
		"header, nothing recorded": {"header", "X-Fetch", "", "\r\nX-Fetch: rs0n\r\n", "X-Fetch"},
		"cookie, nothing recorded": {"cookie", "feed", "", "\r\nCookie: feed=*FUZZ*\r\n", "Cookie"},
		"cookie next to a session": {"cookie", "feed",
			"GET /f HTTP/1.1\r\nHost: x.example.com\r\nCookie: sid=1; feed=a\r\n\r\n",
			"\r\nCookie: sid=1; feed=*FUZZ*\r\n", "Cookie"},
		"query the crawl never saw": {"query", "url",
			"GET /f?a=1 HTTP/1.1\r\nHost: x.example.com\r\n\r\n", "GET /f?a=1&url=rs0n HTTP/1.1\r\n", "url"},
	} {
		v := base
		v.InsertionPoint, v.Parameters, v.RawRequestOverride = c.point, []string{c.param}, c.recorded
		raw, param, refusal := ssrfmapRequest(v)
		if refusal != "" || param != c.wantParam || !strings.Contains(raw, c.want) {
			t.Errorf("%s: param %q, refusal %q, request %q", name, param, refusal, raw)
		}
		if nuclei := SSRFmapRawRequest(v); strings.Contains(nuclei, ssrfmapMarker) ||
			!strings.Contains(nuclei, c.param) {
			t.Errorf("%s: nuclei gets the parameter with a normal value, got %q", name, nuclei)
		}
	}

	recorded := "POST /f HTTP/1.1\nHost: x.example.com\nCookie: feed=a\n\nbody"
	v := base
	v.InsertionPoint, v.Parameters, v.RawRequestOverride = "cookie", []string{"feed"}, recorded
	if got := SSRFmapRawRequest(v); got != recorded {
		t.Errorf("a request that already has the parameter must be left alone: %q", got)
	}
}

func TestSSRFmapUsesTheSchemeOfTheVector(t *testing.T) {
	v := VectorInput{Method: "GET", Scheme: "https", Domain: "x.example.com", Path: "/f",
		InsertionPoint: "query", Parameters: []string{"url"}}
	count := func(args []string) (n int) {
		for _, a := range args {
			if a == "--ssl" {
				n++
			}
		}
		return n
	}
	args, _ := ComposeSSRFmap(v, map[string]any{}, "/tmp/rep")
	if count(args) != 1 {
		t.Errorf("an https target needs --ssl: %v", args)
	}
	if args, _ = ComposeSSRFmap(v, map[string]any{"ssl": true}, "/tmp/rep"); count(args) != 1 {
		t.Errorf("--ssl must be there once: %v", args)
	}
	v.Scheme = "http"
	if args, _ = ComposeSSRFmap(v, map[string]any{}, "/tmp/rep"); count(args) != 0 {
		t.Errorf("an http target must not get --ssl: %v", args)
	}
}

func TestSSRFmapRefusesWhatItCannotSend(t *testing.T) {
	for _, v := range []VectorInput{
		{Method: "DELETE", InsertionPoint: "query"},
		{Method: "POST", InsertionPoint: "query"},
	} {
		v.Domain, v.Path, v.Parameters = "x.example.com", "/f", []string{"url"}
		args, warnings := ComposeSSRFmap(v, map[string]any{}, "/tmp/rep")
		if args != nil || len(warnings) != 1 || !strings.Contains(warnings[0], v.Method) {
			t.Errorf("%s %s: args %v, warnings %q", v.Method, v.InsertionPoint, args, warnings)
		}
	}
}

func TestSSRFmapWithoutAnswersIsUntested(t *testing.T) {
	for name, c := range map[string]struct{ stdout, want string }{
		"answered": {"\n[INFO] Requests answered: 19, failed: 3\n", ""},
		"target down": {"\x1b[31m[ERROR]:\x1b[0mConnection refused\n[INFO] Requests answered: 0, failed: 1\n",
			"answered none of SSRFmap's requests"},
		"stopped early": {"[INFO]:Module 'aws' launched !\n", "stopped before its last step"},
	} {
		got := ssrfmapIncomplete(c.stdout, "")
		if (c.want == "") != (got == "") || !strings.Contains(got, c.want) {
			t.Errorf("%s: %q", name, got)
		}
	}
}

// The aws module prints every address it tries, and one of them ends in "security-credentials".
func TestSSRFmapReportsSecretsNotAddresses(t *testing.T) {
	row := vectorRow{ID: "v1", InsertionPoint: "query", Method: "GET", Parameters: []string{"url"}}
	stdout := "[INFO]:Reading file : http://169.254.169.254:80/latest/meta-data/iam/security-credentials/\n" +
		"<p>Not found</p>\n" +
		"[INFO]:Writing file : http://169.254.169.254:80/latest/meta-data/iam/security-credentials/ to /tmp/x\n"
	if findings := parseSSRFmapOutput(stdout, "", row); len(findings) != 0 {
		t.Errorf("an address that was tried is not a finding: %+v", findings)
	}
	for _, line := range []string{
		`  "SecretAccessKey" : "wJalrXUtnFEMI",`,
		`{"access_token":"ya29.x","expires_in":3599}`,
		"[INFO]:Found credential tomcat:s3cret",
	} {
		if findings := parseSSRFmapOutput(stdout+line+"\n", "", row); len(findings) != 1 {
			t.Errorf("%q: %d findings", line, len(findings))
		}
	}
}

// Every scan with the field left alone carried two warnings about a template set nobody chose.
func TestNucleiTemplateSetsLeftAloneAreNotAWarning(t *testing.T) {
	var warnings []string
	if paths := nucleiTemplatePaths(map[string]any{}, &warnings); len(paths) != len(nucleiDefaultTemplateSets) || len(warnings) != 0 {
		t.Errorf("got %v, warnings %v", paths, warnings)
	}
	paths := nucleiTemplatePaths(map[string]any{"templates": "nope"}, &warnings)
	if len(paths) != len(nucleiDefaultTemplateSets) || len(warnings) != 2 {
		t.Errorf("a set that does not exist is still reported: %v, %v", paths, warnings)
	}
}
