package utils

import (
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
)

func commixLine(kind, name string) string {
	return "[\x1b[94m10:00:00\x1b[0m] [info] Setting " + kind + " parameter '" + name + "' for tests.\n"
}

// Every line here is commix's own. It went on to print "does not seem to be injectable" and exit 0.
func TestAParameterCommixNeverTestedIsNotClean(t *testing.T) {
	notInside := "[warning] Provided parameter 'cmd' is not inside the POST.\n"
	severalNotInside := "[warning] Provided parameters 'cmd, id' are not inside the POST.\n"
	for name, tc := range map[string]struct {
		stdout, point string
		params        []string
		want          string
	}{
		"name taken for a header":       {commixLine("HTTP Header", "host"), "query", []string{"host"}, "HTTP header"},
		"tested, then the header too":   {commixLine("GET", "host") + commixLine("HTTP Header", "host"), "query", []string{"host"}, ""},
		"json":                          {commixLine("POST JSON", "host"), "body", []string{"host"}, ""},
		"not found in the body":         {notInside, "body", []string{"cmd"}, "did not find"},
		"one of two not found":          {severalNotInside + commixLine("POST", "a"), "body", []string{"a", "id"}, "parameter id"},
		"other parameter was not found": {notInside + commixLine("GET", "a"), "query", []string{"a"}, ""},
		"a real header vector":          {commixLine("HTTP Header", "user-agent"), "header", []string{"User-Agent"}, ""},
	} {
		got := commixMissedInput(tc.stdout, vectorRow{InsertionPoint: tc.point, Parameters: tc.params})
		if (tc.want == "") != (got == "") || !strings.Contains(got, tc.want) {
			t.Errorf("%s: %q, want %q", name, got, tc.want)
		}
	}
}

func TestCommixMarksTheOnlyFieldOfAJSONBody(t *testing.T) {
	compose := func(body, param string) []string {
		args, _ := ComposeCommix(VectorInput{Method: "POST", Scheme: "http", Domain: "shop.example.com", Path: "/ping",
			InsertionPoint: "body", Parameters: []string{param}, EvidenceURL: "http://shop.example.com/ping",
			ContentType: "application/json", Body: body}, nil, "")
		return args
	}
	if args := compose(`{"id": 7}`, "id"); !slices.Contains(args, `{"id": "7INJECT_HERE"}`) || slices.Contains(args, "-p") {
		t.Errorf("commix cannot find the only field of a JSON body by name: %q", args)
	}
	if args := compose(`{"id":7,"b":1}`, "id"); !slices.Contains(args, `{"id":7,"b":1}`) || !slices.Contains(args, "-p") {
		t.Errorf("a body with two fields is aimed with -p: %q", args)
	}
}

func TestAnInconclusiveRunIsStoredAsUntested(t *testing.T) {
	ctx := triageTestDB(t)
	server := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer server.Close()
	advice := "all tested parameters do not appear to be injectable. As heuristic test turned out positive " +
		"you are strongly advised to continue on with the tests."
	for output, want := range map[string]string{advice: "error", "all tested parameters do not appear to be injectable.": "clean"} {
		fakeVectorTool(t, fakeToolRun{output: output})
		got := runVectorScanCase(t, ctx, vectorScanCase{target: server.URL, vector: queryVector("/page"),
			tool: VectorTool{Inconclusive: sqlmapInconclusive}})
		if got.status != want || (want == "error" && !strings.Contains(got.reason, "Ghauri")) {
			t.Errorf("%q: %s (%s), want %s", output, got.status, got.reason, want)
		}
	}
	if tool, _ := VectorToolByKey("sqlmap"); tool.Inconclusive == nil {
		t.Error("sqlmap no longer has the check")
	}
	if tool, _ := VectorToolByKey("commix"); tool.Inconclusive == nil {
		t.Error("commix no longer has the check")
	}
}
