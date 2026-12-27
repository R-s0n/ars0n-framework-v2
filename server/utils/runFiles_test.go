package utils

import (
	"strings"
	"testing"

	"github.com/google/uuid"
)

// Two scans can run in one container at the same time. A folder or file with a fixed name is then replaced
// or deleted by the other scan, and its results are lost or mixed.
func TestTwoRunsOfATestToolNeverShareAFile(t *testing.T) {
	vector := VectorInput{
		Method: "POST", Scheme: "https", Domain: "app.example.com", Path: "/search", InsertionPoint: "query",
		Parameters: []string{"q"}, ObservedValues: map[string]string{"q": "a"},
		RawRequestOverride: "POST /search?q=a HTTP/1.1\r\nHost: app.example.com\r\n\r\n",
	}
	composed := 0
	for _, tool := range VectorTools() {
		if tool.Compose == nil {
			continue
		}
		args, _ := tool.Compose(vector, map[string]any{}, "/tmp/run-one")
		if len(args) > 0 {
			composed++
		}
		for _, arg := range append(vectorExecPrefix(tool, "/tmp/run-one"), args...) {
			if strings.Contains(arg, "/tmp/") && !strings.Contains(arg, "/tmp/run-one") {
				t.Errorf("%s uses %q in every run", tool.Key, arg)
			}
		}
	}
	if composed < 10 {
		t.Fatalf("only %d tools gave a command, so this checks too little", composed)
	}
	ghauri, _ := VectorToolByKey("ghauri")
	if got := strings.Join(vectorExecPrefix(ghauri, "/tmp/run-one"), " "); !strings.Contains(got, "-e HOME=/tmp/run-one.home ") {
		t.Errorf("Ghauri keeps its sessions in the shared home folder: %s", got)
	}
}

func TestHttpxAsksTheDNSOfTheComputer(t *testing.T) {
	ctx := wildcardTestDB(t)
	useFakeDocker(t, "", 0)
	target := targetWithHTTP(t, ctx, TargetHTTP{})
	for own, want := range map[string]string{"": "127.0.0.11", "192.0.2.53": "192.0.2.53"} {
		id := uuid.New().String()
		companyMustExec(t, ctx, `INSERT INTO httpx_scans (scan_id, domain, status, scope_target_id) VALUES ($1, 'example.com', 'pending', $2)`, id, target)
		argv := commandWith(t, dockerCommands(t, func() {
			ExecuteAndParseHttpxScan(id, "example.com", &HttpxScanConfig{Resolvers: own})
		}), " httpx -", "-json")
		if got := argvValue(argv, "-resolvers"); got != want {
			t.Errorf("with %q typed httpx asks %q, want %q", own, got, want)
		}
	}
}
