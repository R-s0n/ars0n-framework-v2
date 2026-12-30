package main

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"ars0n-framework-v2-server/utils"
	"github.com/google/uuid"
)

func ownToolSpec(name, feed, cmd, settings string) string {
	return fmt.Sprintf(`{"format":"ars0n-tool","version":1,"name":%q,"about":"x","image":%q,"takes":"subdomains","gives":"subdomains","feed":%q,"command":%q,"settings":%s,"read":{"mode":"lines"},"minutes":5}`,
		name, testTLSXImageSpec, feed, cmd, settings)
}

// setupOwnToolStep makes a wildcard target with n subdomains, one tool and a workflow with that tool in a custom step
func setupOwnToolStep(t *testing.T, ctx context.Context, router http.Handler, admin *utils.AuthUser, spec string, n int) (targetID string, tool utils.CustomToolRecord, stepKey, wfID string) {
	t.Helper()
	targetID = uuid.New().String()
	mustExec(t, ctx, `INSERT INTO scope_targets (id, type, mode, scope_target, active) VALUES ($1::uuid,'Wildcard','Passive','*.northwind.example',false)`, targetID)
	t.Cleanup(func() {
		_, _ = dbPool.Exec(context.Background(), `DELETE FROM scope_targets WHERE id=$1::uuid`, targetID)
	})
	for i := 0; i < n; i++ {
		mustExec(t, ctx, `INSERT INTO consolidated_subdomains (id, scope_target_id, subdomain) VALUES (gen_random_uuid(), $1::uuid, $2)`, targetID, fmt.Sprintf("h%03d.northwind.example", i))
	}
	code, txt := doCustomReq(t, router, "POST", "/custom-tools", admin, spec, &tool)
	if code != 201 {
		t.Fatalf("create tool: %d %s", code, txt)
	}
	var wf struct {
		ID string `json:"id"`
	}
	body := fmt.Sprintf(`{"name":"ot %s","base":"wildcard","steps":[{"id":"certs1","kind":"custom","title":"Certs","parent":null,"tools":[{"tool_id":%q}]}]}`, uuid.New().String()[:8], tool.ID)
	code, txt = doCustomReq(t, router, "POST", "/workflows", admin, body, &wf)
	if code >= 300 {
		t.Fatalf("create wf: %d %s", code, txt)
	}
	wfID = wf.ID
	mustExec(t, ctx, `UPDATE scope_targets SET workflow_id=$2::uuid WHERE id=$1::uuid`, targetID, wfID)
	stepKey = "custom/" + wfID + "/certs1/" + tool.Slug
	return
}

func startOwnTool(t *testing.T, router http.Handler, admin *utils.AuthUser, targetID, toolID, stepKey string) (int, string, string) {
	var out struct {
		ScanID string `json:"scan_id"`
	}
	code, txt := doCustomReq(t, router, "POST", "/scopetarget/"+targetID+"/custom-tools/"+toolID+"/run", admin, fmt.Sprintf(`{"step_key":%q}`, stepKey), &out)
	return code, txt, out.ScanID
}

// Postgres text takes neither NUL bytes nor broken UTF-8. Such output once left the run on "running".
func TestCustomToolRunWithBrokenTextOutput(t *testing.T) {
	for name, payload := range map[string][]byte{
		"latin1": []byte("a.northwind.example\ntitle: caf\xe9\nb.northwind.example\n"),
		"nul":    []byte("a.northwind.example\nx\x00y\nb.northwind.example\n"),
	} {
		t.Run(name, func(t *testing.T) {
			ctx := openToolScanTestDB(t)
			t.Setenv("ARS0N_CUSTOM_TOOLS", "1")
			router := buildRouter()
			admin := createCustomTestUser(t, ctx, "admin", "session", nil)
			targetID, tool, key, _ := setupOwnToolStep(t, ctx, router, admin, ownToolSpec("ot"+name, "file", "-l {targets}", "[]"), 3)
			defer utils.SetBrokerCustomHooksForTest(nil, func(ctx context.Context, req utils.BrokerCustomRunReq, o, e func([]byte)) (int, error) {
				o(payload)
				return 0, nil
			})()
			code, txt, scan := startOwnTool(t, router, admin, targetID, tool.ID, key)
			if code != 202 {
				t.Fatalf("%d %s", code, txt)
			}
			d := waitCustomRunTerminal(t, router, targetID, scan, admin)
			if d.Status != "success" || len(d.Items) < 2 {
				t.Errorf("status=%q items=%q err=%q", d.Status, d.Items, d.Error)
			}
		})
	}
}

func TestCustomToolEachKeepsContainersApart(t *testing.T) {
	ctx := openToolScanTestDB(t)
	t.Setenv("ARS0N_CUSTOM_TOOLS", "1")
	router := buildRouter()
	admin := createCustomTestUser(t, ctx, "admin", "session", nil)
	targetID, tool, key, _ := setupOwnToolStep(t, ctx, router, admin, ownToolSpec("oteach", "each", "-u {target}", "[]"), 40)
	var calls int64
	// Every container prints 50 whole lines, one line per chunk, as a line-buffered tool does.
	defer utils.SetBrokerCustomHooksForTest(nil, func(ctx context.Context, req utils.BrokerCustomRunReq, o, e func([]byte)) (int, error) {
		n := atomic.AddInt64(&calls, 1)
		for i := 0; i < 50; i++ {
			o([]byte(fmt.Sprintf("r%d-%d.northwind.example\n", n, i)))
		}
		return 0, nil
	})()
	code, txt, scan := startOwnTool(t, router, admin, targetID, tool.ID, key)
	if code != 202 {
		t.Fatalf("%d %s", code, txt)
	}
	d := waitCustomRunTerminal(t, router, targetID, scan, admin)
	bad := 0
	ex := ""
	for _, v := range d.Items {
		if strings.Count(v, ".northwind.example") != 1 || !strings.HasPrefix(v, "r") {
			bad++
			ex = v
		}
	}
	if len(d.Items) != 2000 || bad > 0 {
		t.Errorf("want 2000 clean items, got %d, %d garbled, e.g. %q", len(d.Items), bad, ex)
	}
}

func TestCustomToolEachKeepsHalfLinesApart(t *testing.T) {
	ctx := openToolScanTestDB(t)
	t.Setenv("ARS0N_CUSTOM_TOOLS", "1")
	router := buildRouter()
	admin := createCustomTestUser(t, ctx, "admin", "session", nil)
	targetID, tool, key, _ := setupOwnToolStep(t, ctx, router, admin, ownToolSpec("otpart", "each", "-u {target}", "[]"), 8)
	defer utils.SetBrokerCustomHooksForTest(nil, func(ctx context.Context, req utils.BrokerCustomRunReq, o, e func([]byte)) (int, error) {
		h := req.Args[1]
		o([]byte("found-"))
		time.Sleep(40 * time.Millisecond)
		o([]byte(h + "\n"))
		return 0, nil
	})()
	_, _, scan := startOwnTool(t, router, admin, targetID, tool.ID, key)
	d := waitCustomRunTerminal(t, router, targetID, scan, admin)
	for _, v := range d.Items {
		if strings.Count(v, "found-") != 1 {
			t.Errorf("garbled %q", v)
		}
	}
	if len(d.Items) != 8 {
		t.Errorf("items %d %q", len(d.Items), d.Items)
	}
}

// Tools are references. A change in the tool must not break the steps that already use it.
func TestCustomToolChangeKeepsStepsWorking(t *testing.T) {
	ctx := openToolScanTestDB(t)
	t.Setenv("ARS0N_CUSTOM_TOOLS", "1")
	router := buildRouter()
	admin := createCustomTestUser(t, ctx, "admin", "session", nil)
	spec := ownToolSpec("otedit", "file", "-l {targets} -p {port} -c {conns}", `[{"key":"port","label":"Port","kind":"text","default":"443"},{"key":"conns","label":"Conns","kind":"number","default":300,"min":1,"max":1000}]`)
	targetID, tool, key, wfID := setupOwnToolStep(t, ctx, router, admin, spec, 2)
	// a person saves both values on the step (what the Configure form sends)
	body := fmt.Sprintf(`{"name":"ot edit","base":"wildcard","steps":[{"id":"certs1","kind":"custom","title":"Certs","parent":null,"tools":[{"tool_id":%q,"settings":{"port":"8443","conns":900}}]}]}`, tool.ID)
	if code, txt := doCustomReq(t, router, "PUT", "/workflows/"+wfID, admin, body, nil); code != 200 {
		t.Fatalf("%d %s", code, txt)
	}
	var got []string
	defer utils.SetBrokerCustomHooksForTest(nil, func(ctx context.Context, req utils.BrokerCustomRunReq, o, e func([]byte)) (int, error) {
		got = req.Args
		return 0, nil
	})()
	// now the tool's author removes one setting and lowers a maximum
	spec2 := ownToolSpec("otedit", "file", "-l {targets} -c {conns}", `[{"key":"conns","label":"Conns","kind":"number","default":50,"min":1,"max":500}]`)
	if code, txt := doCustomReq(t, router, "PUT", "/custom-tools/"+tool.ID, admin, spec2, nil); code != 200 {
		t.Fatalf("update: %d %s", code, txt)
	}
	code, txt, scan := startOwnTool(t, router, admin, targetID, tool.ID, key)
	if code != 202 {
		t.Errorf("run after tool edit refused: %d %s", code, txt)
	} else {
		waitCustomRunTerminal(t, router, targetID, scan, admin)
		// 900 is over the new maximum of 500, so the tool's own default is used.
		if len(got) != 4 || got[3] != "50" {
			t.Errorf("want the default of 50 for a value the tool no longer accepts, got %q", got)
		}
	}
	if code, txt := doCustomReq(t, router, "PUT", "/workflows/"+wfID, admin, strings.Replace(body, "ot edit", "ot edit2", 1), nil); code != 200 {
		t.Errorf("saving the workflow after the tool edit refused: %d %s", code, txt)
	}
	// A bad value a person sends with a run is still refused.
	code, _ = doCustomReq(t, router, "POST", "/scopetarget/"+targetID+"/custom-tools/"+tool.ID+"/run", admin,
		fmt.Sprintf(`{"step_key":%q,"settings":{"conns":900}}`, key), nil)
	if code != 400 {
		t.Errorf("a bad value in the run request was accepted: %d", code)
	}
}

// A built-in tool can move into another step. Auto scan then runs that tool, and not the rest of the
// step it came from.
func TestAutoScanFollowsMovedTool(t *testing.T) {
	ctx := openToolScanTestDB(t)
	t.Setenv("ARS0N_CUSTOM_TOOLS", "1")
	router := buildRouter()
	admin := createCustomTestUser(t, ctx, "admin", "session", nil)
	filterFor := func(steps string) *utils.TargetWorkflowFilter {
		var wf struct {
			ID string `json:"id"`
		}
		code, txt := doCustomReq(t, router, "POST", "/workflows", admin,
			fmt.Sprintf(`{"name":"moved %s","base":"wildcard","steps":%s}`, uuid.New().String()[:8], steps), &wf)
		if code >= 300 {
			t.Fatalf("create workflow: %d %s", code, txt)
		}
		id := uuid.New().String()
		mustExec(t, ctx, `INSERT INTO scope_targets (id, type, mode, scope_target, active, workflow_id) VALUES ($1::uuid,'Wildcard','Passive','*.northwind.example',false,$2::uuid)`, id, wf.ID)
		t.Cleanup(func() { _, _ = dbPool.Exec(context.Background(), `DELETE FROM scope_targets WHERE id=$1::uuid`, id) })
		f, err := utils.LoadTargetWorkflowFilter(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		return f
	}
	const mine = `{"id":"mine","kind":"custom","title":"Mine","parent":null,"moved_tools":["wildcard/subdomain-scraping/gau"]}`

	f := filterFor("[" + mine + "]")
	if f.ShouldSkip("subdomain-scraping", "gau") {
		t.Error("the moved tool is skipped although a step of this workflow has it")
	}
	if !f.ShouldSkip("subdomain-scraping", "subfinder") {
		t.Error("a tool the workflow doesn't have would run")
	}

	const origin = `{"id":"subdomain-scraping","parent":null,"off_tools":["gau"]}`
	for _, steps := range []string{"[" + mine + "," + origin + "]", "[" + origin + "," + mine + "]"} {
		f = filterFor(steps)
		if f.ShouldSkip("subdomain-scraping", "gau") || f.ShouldSkip("subdomain-scraping", "subfinder") {
			t.Errorf("a tool of the workflow is skipped with the steps %s", steps)
		}
	}
}
