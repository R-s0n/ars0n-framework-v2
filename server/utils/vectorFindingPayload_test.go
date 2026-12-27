package utils

import (
	"strings"
	"testing"
)

// xssFuzz prints the address with its payload in it, and every finding used to be stored with the
// address the vector was recorded with and no payload at all.
func TestXSSFuzzFindingsKeepThePayloadThatWorked(t *testing.T) {
	row := vectorRow{ID: "v1", Method: "GET", Scheme: "http", Domain: "shop.example.com", Path: "/search",
		InsertionPoint: "query", Parameters: []string{"q"},
		EvidenceURL: "http://shop.example.com/search?q=hello&page=2"}
	reflected := "[+] Parameter q not handling dangerous characters properly!\n"
	hit := "http://shop.example.com/search?q=randomstring<a b=1&c>&page=2\n"
	const payload = "randomstring<a b=1&c>"

	for name, tc := range map[string]struct{ stdout, kind, payload string }{
		"characters only":  {reflected, "R", xssFuzzProbe},
		"whole payload":    {reflected + "[+] Got Something! " + hit + "[+] Got Something! http://shop.example.com/search?q=randomstring2&page=2\n", "R", payload},
		"alert was raised": {reflected + "[+] XSS Validated at " + hit + "[+] Got Something! " + hit, "V", payload},
		"payload file":     {"[+] Got Something! http://shop.example.com/search?q=<svg>&page=2\n", "R", "<svg>"},
	} {
		findings := parseXSSFuzzOutput(tc.stdout, "", row)
		if len(findings) != 1 {
			t.Errorf("%s: %d findings, want 1", name, len(findings))
			continue
		}
		f := findings[0]
		if f.Kind != tc.kind || f.Payload != tc.payload || f.Param != "q" {
			t.Errorf("%s: kind %q payload %q param %q", name, f.Kind, f.Payload, f.Param)
		}
		sent := observedQueryValues(f.URL)
		if sent["q"] != tc.payload || sent["page"] != "2" {
			t.Errorf("%s: the link does not carry the payload: %s", name, f.URL)
		}
	}
}

// Measured: with -V and no browser it prints this and exits 0, which was stored as clean.
func TestAnXSSFuzzErrorIsNotAFinishedRun(t *testing.T) {
	tool, _ := VectorToolByKey("xssfuzz")
	if why := tool.Incomplete("\x1b[32m[-] Error: unknown error: failed to start a thread\nStacktrace:\n", ""); why == "" {
		t.Error("a run that ended with an exception reads as finished")
	}
	if why := tool.Incomplete("[+] Testing Parameters:q\n[-] No Valid Payloads Found\n", ""); why != "" {
		t.Errorf("an ordinary clean run was called unfinished: %s", why)
	}
}

func TestSSTImapPayloadRendersANumber(t *testing.T) {
	for injection, want := range map[string]string{
		"{{*}}": "{{7*7}}", "<%=*%>": "<%=7*7%>", "1}}{{*}}": "1}}{{7*7}}", `a\n*`: "a\n7*7",
		"*": "7*7", "": "", "{* x *}": "",
	} {
		if got := sstimapPayload(injection); got != want {
			t.Errorf("%q: %q, want %q", injection, got, want)
		}
	}
}

// The payload column held the parameter's ordinary value, so the steps asked for a request with
// nothing in it.
func TestTInjAFindingsCarryAPolyglotAndItsExchange(t *testing.T) {
	report := func(engine string) string {
		return `{"id":0,"url":"http://shop.example.com/tpl?name=bob","parameters":[{"name":"name","type":"Query",` +
			`"defaultValues":["bob"],"isParameterVulnerable":true,"certainty":"High","identifiedEngine":"` + engine + `",` +
			`"requests":[` +
			`{"conclusion":"The polyglot A was rendered in a modified way: [x] (HTML encoded)","polyglot":"A","request":"GET /a HTTP/1.1"},` +
			`{"conclusion":"The polyglot B was rendered in a modified way: [x]","polyglot":"B","request":"GET /b HTTP/1.1","response":"HTTP/1.1 200 OK"},` +
			`{"conclusion":"The polyglot C was rendered in a modified way: [49]","polyglot":"C","request":"GET /c HTTP/1.1"},` +
			`{"conclusion":"The polyglot D was rendered unmodified","polyglot":"D","request":"GET /d HTTP/1.1"}]}]}`
	}
	row := vectorRow{ID: "v1", InsertionPoint: "query", Method: "GET"}
	for engine, want := range map[string]string{"unknown": "B", "Jinja2": "C"} {
		f := parseTInjAReport("", report(engine), row)[0]
		if f.Payload != want || !strings.HasPrefix(f.RawRequest, "GET /"+strings.ToLower(want)) {
			t.Errorf("%s: payload %q request %q, want %s", engine, f.Payload, f.RawRequest, want)
		}
	}
}

func TestTheGenericStepsSendThePayloadOrSayThereIsNone(t *testing.T) {
	f := FindingForRepro{Tool: "sstimap", Kind: "template-injection", Method: "GET", InsertionPoint: "query",
		Param: "name", Payload: "{{7*7}}", URL: "http://shop.example.com/tpl?name=bob"}
	r := BuildFindingReproduction(f)
	if want := "http://shop.example.com/tpl?name=%7B%7B7%2A7%7D%7D"; r.URL != want || !strings.Contains(r.Curl, want) {
		t.Errorf("the payload is not in the link: %s %s", r.URL, r.Curl)
	}
	f.Payload = ""
	if r = BuildFindingReproduction(f); !strings.Contains(r.Steps[0], "did not report the payload") {
		t.Errorf("nothing says the payload is unknown: %q", r.Steps[0])
	}
}
