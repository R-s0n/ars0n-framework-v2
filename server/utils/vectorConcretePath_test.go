package utils

import (
	"strings"
	"testing"
)

func pathVectorInput() VectorInput {
	return VectorInput{
		Method: "GET", Scheme: "http", Domain: "shop.example.com", Port: 8081,
		Path: "/users/{id}/settings", InsertionPoint: "path", Parameters: []string{"{id}"},
		EvidenceURL: "http://shop.example.com:8081/users/42/settings?tab=billing",
	}
}

// A templated segment sent as written is a route the application does not have, and the tool reports
// its not-found page as clean. Every composer takes its URL from TargetURL, so the rule is checked
// over every registered tool rather than one at a time.
func TestNoToolIsSentATemplatedPath(t *testing.T) {
	for _, tool := range VectorTools() {
		for _, point := range []string{"query", "path", "cookie", "header", "body"} {
			v := pathVectorInput()
			v.InsertionPoint = point
			if point != "path" {
				v.Parameters = []string{"tab"}
			}
			args, _ := tool.Compose(v, map[string]any{}, "/tmp/report")
			for _, arg := range args {
				if strings.Contains(arg, "shop.example.com") && strings.Contains(arg, "{id}") {
					t.Errorf("%s, %s vector: sent a templated URL %q", tool.Key, point, arg)
				}
			}
		}
	}
}

func TestTargetURLUsesTheObservedPath(t *testing.T) {
	for _, tc := range []struct {
		name, path, evidence, point, want string
	}{
		{"cookie vector", "/users/{id}", "http://a.test/users/42", "cookie", "http://a.test/users/42"},
		{"trailing slash that consolidation dropped", "/users/{id}", "http://a.test/users/42/", "cookie", "http://a.test/users/42/"},
		{"part of a segment", "/order-{uuid}", "http://a.test/order-9f", "cookie", "http://a.test/order-9f"},
		{"no evidence", "/users/{id}", "", "cookie", "http://a.test/users/rs0n"},
		{"evidence for another route", "/users/{id}", "http://a.test/a/b/c", "cookie", "http://a.test/users/rs0n"},
		{"path edited since", "/v2/users/{id}", "http://a.test/v1/users/42", "cookie", "http://a.test/v2/users/42"},
		{"query vector keeps its query", "/users/{id}", "http://a.test/users/42?q=shoes", "query", "http://a.test/users/42?q=shoes"},
	} {
		v := VectorInput{Scheme: "http", Domain: "a.test", Path: tc.path, InsertionPoint: tc.point,
			Parameters: []string{"q"}, EvidenceURL: tc.evidence}
		if got := v.TargetURL(); got != tc.want {
			t.Errorf("%s: got %q, want %q", tc.name, got, tc.want)
		}
	}
}

// An operator who corrects the scheme or host of a vector must not have it undone by the URL the
// vector was first seen at.
func TestAnEditedSchemeAndHostReachTheTool(t *testing.T) {
	v := VectorInput{Scheme: "http", Domain: "new.example.com", Port: 8080, Path: "/search",
		InsertionPoint: "query", Parameters: []string{"q"},
		EvidenceURL: "https://old.example.com/search?q=shoes"}
	if got, want := v.TargetURL(), "http://new.example.com:8080/search?q=shoes"; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}

// The marker belongs on the segment that was templated. On the last one, /users/42/settings would be
// tested on the word "settings".
func TestPathMarkerGoesOnTheTemplatedSegment(t *testing.T) {
	v := pathVectorInput()
	for name, tc := range map[string]struct{ got, want string }{
		"sqlmap and ghauri": {sqliTargetURL(v), "/users/42*/settings?tab=billing"},
		"commix":            {commixTargetURL(v), "/users/INJECT_HERE/settings?tab=billing"},
		"SSTImap":           {sstimapTargetURL(v), "/users/*/settings?tab=billing"},
		"LFImap":            {lfimapTargetURL(v, "{id}"), "/users/" + lfimapPlaceholder + "/settings?tab=billing"},
	} {
		if want := "http://shop.example.com:8081" + tc.want; tc.got != want {
			t.Errorf("%s: got %q, want %q", name, tc.got, want)
		}
	}

	v.Path, v.EvidenceURL = "/files/report", "http://shop.example.com:8081/files/report"
	if got := sqliTargetURL(v); got != "http://shop.example.com:8081/files/report*" {
		t.Errorf("nothing templated: the last segment is the one to mark, got %q", got)
	}
}

// Sending one scan per observed id would repeat a thousand request scan for every product seen.
func TestEndpointToolsStillGroupByTheStoredPath(t *testing.T) {
	a, b := pathVectorInput(), pathVectorInput()
	b.InsertionPoint = "cookie"
	b.EvidenceURL = "http://shop.example.com:8081/users/77/settings"
	for _, key := range []string{"wcvs", "cacheboom", "http2smugl"} {
		tool, ok := VectorToolByKey(key)
		if !ok || tool.DedupeKey == nil {
			t.Fatalf("%s has no dedupe key", key)
		}
		if tool.DedupeKey(a) != tool.DedupeKey(b) {
			t.Errorf("%s: %q and %q are one endpoint", key, tool.DedupeKey(a), tool.DedupeKey(b))
		}
	}
}
