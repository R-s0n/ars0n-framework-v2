package utils

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

const heldQueryKey = "live key*7f3a91"

// Each tool that is given the stored cookies and headers has to be given the credentials that travel
// in the address as well, or it tests the login page and calls it clean.
func TestStoredQueryCredentialsReachEveryAuthenticatedTool(t *testing.T) {
	v := VectorInput{VectorID: "v", Method: "GET", Scheme: "https", Domain: "app.example.test",
		Path: "/items", InsertionPoint: "query", Parameters: []string{"q"},
		EvidenceURL:         "https://app.example.test/items?api_key=expired&q=shoes",
		ResponseContentType: "text/html",
		QueryCredentials:    map[string]string{"api_key": heldQueryKey}}
	for _, key := range []string{"commix", "sstimap", "tinja", "lfimap", "sqlmap", "ghauri", "dalfox",
		"domdig", "xssfuzz"} {
		tool, ok := VectorToolByKey(key)
		if !ok {
			t.Fatalf("no tool %q", key)
		}
		args, warnings := tool.Compose(v, map[string]any{}, "/tmp/report")
		line := strings.Join(args, " ")
		if strings.Count(line, "api_key=live+key%2A7f3a91") != 1 || strings.Contains(line, "expired") {
			t.Errorf("%s: %s", key, line)
		}
		if strings.Contains(strings.Join(warnings, " "), "NO CREDENTIALS") {
			t.Errorf("%s says the scan was anonymous: %v", key, warnings)
		}
	}
	if raw := SSRFmapRawRequest(v); !strings.HasPrefix(raw, "GET /items?api_key=live+key%2A7f3a91&q=shoes HTTP/1.1") {
		t.Errorf("raw request: %q", raw)
	}

	v.InsertionPoint, v.Path = "path", "/items/{id}/notes"
	v.EvidenceURL = "https://app.example.test/items/7/notes"
	args, _ := ComposeSqlmap(v, map[string]any{}, "/tmp/report")
	if line := strings.Join(args, " "); !strings.Contains(line, "/items/7*/notes?api_key=live+key%2A7f3a91") {
		t.Errorf("path vector: %s", line)
	}
}

func TestTheRedirectProbeKeepsQueryCredentials(t *testing.T) {
	v := VectorInput{Method: "GET", Scheme: "https", Domain: "app.example.test", Path: "/go",
		InsertionPoint: "query", Parameters: []string{"next", "api_key"},
		EvidenceURL:      "https://app.example.test/go?next=home&api_key=old",
		QueryCredentials: map[string]string{"api_key": "fresh-key-1"}}
	for param, want := range map[string]string{
		"next":    "api_key=fresh-key-1&next=%0ahttp://x",
		"api_key": "next=rs0n&api_key=%0ahttp://x",
	} {
		req, err := buildSSRFProbe(context.Background(), v, param, "%0ahttp://x", cmdiCredentials{})
		if err != nil || req.URL.RawQuery != want {
			t.Errorf("%s: got %v %v, want %s", param, req.URL.RawQuery, err, want)
		}
	}

	v.InsertionPoint, v.Path = "path", "/proxy/{url}/view"
	v.EvidenceURL = "https://app.example.test/proxy/abc/view"
	req, err := buildSSRFProbe(context.Background(), v, "", "http:%2f%2fx", cmdiCredentials{})
	if err != nil || req.URL.EscapedPath() != "/proxy/http:%2f%2fx/view" {
		t.Errorf("the payload has to replace the segment that was seen to vary: %v %v", req.URL, err)
	}
}

// The address is in the command, in what the tool prints and in what it reports, so all three carry
// the value unless it is taken out.
func TestAQueryCredentialIsSentToItsHostAndNeverStored(t *testing.T) {
	ctx := triageTestDB(t)
	server := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer server.Close()

	run := func(owner, output string, target string) (vectorScanOutcome, string) {
		before := cmdiHeldCredentials
		cmdiHeldCredentials = func(_, host string) *ScopedAuthMaterial {
			if host != owner {
				return nil
			}
			return &ScopedAuthMaterial{QueryParams: map[string]string{"api_key": heldQueryKey}}
		}
		t.Cleanup(func() { cmdiHeldCredentials = before })
		fakeVectorTool(t, fakeToolRun{output: output})
		given := ""
		got := runVectorScanCase(t, ctx, vectorScanCase{target: target, vector: queryVector("/a"),
			tool: VectorTool{
				Compose: func(v VectorInput, _ map[string]any, _ string) ([]string, []string) {
					given = v.TargetURL()
					return []string{"-u", given}, []string{"testing " + given}
				},
				Parse: func(stdout, _ string, row vectorRow) []VectorFinding {
					if !strings.Contains(stdout, "VULNERABLE") {
						return nil
					}
					return []VectorFinding{{VectorID: row.ID, Tool: "helper", Kind: "test", URL: given,
						Evidence: stdout, RawRequest: "GET " + given + " HTTP/1.1\r\n\r\n"}}
				},
			}})
		return got, given
	}

	const sent = "api_key=live+key%2A7f3a91"
	got, given := run("127.0.0.1", "VULNERABLE "+heldQueryKey+" /a?"+sent+"&q=1", server.URL)
	if !strings.Contains(given, sent) {
		t.Errorf("the tool was given %s", given)
	}
	if got.findings != 1 || !strings.Contains(got.stored, "api_key="+redactedPlaceholder) {
		t.Errorf("got %+v", got)
	}
	if strings.Contains(got.stored, "7f3a91") {
		t.Errorf("the value was stored: %s", got.stored)
	}

	// A target that cannot be reached puts the whole address into the error.
	server.Close()
	if got, _ := run("127.0.0.1", "scan finished", server.URL); strings.Contains(got.stored, "7f3a91") {
		t.Errorf("the value was stored with an error: %s", got.stored)
	}

	if _, given := run("other.example.test", "scan finished", server.URL); strings.Contains(given, "api_key") {
		t.Errorf("a credential for another host was sent: %s", given)
	}
}
