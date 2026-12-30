package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"ars0n-framework-v2-server/utils"
	"github.com/google/uuid"
)

const testTLSXImageSpec = "docker.io/projectdiscovery/tlsx:v1.5.0@sha256:6ee6a07c5a633149d5e0482c6df654c9975be97bb7733ec91faaa72a7940295b"

func createCustomTestUser(t *testing.T, ctx context.Context, role, authMethod string, scopes []string) *utils.AuthUser {
	t.Helper()
	uid := uuid.New().String()
	email := "owntools-" + role + "-" + uid[:8] + "@northwind.example"
	if _, err := dbPool.Exec(ctx, `
		INSERT INTO users (id, email, display_name, role)
		VALUES ($1::uuid, $2, $3, $4)`, uid, email, "Test "+role, role); err != nil {
		t.Fatalf("insert test user: %v", err)
	}
	t.Cleanup(func() {
		_, _ = dbPool.Exec(context.Background(), `DELETE FROM users WHERE id = $1::uuid`, uid)
	})
	return &utils.AuthUser{
		ID:              uid,
		Email:           email,
		Role:            role,
		AuthMethod:      authMethod,
		TokenClientType: "",
		TokenScopes:     scopes,
		CSRFToken:       "csrf-" + uid[:8],
	}
}

func mustExec(t *testing.T, ctx context.Context, sql string, args ...interface{}) {
	t.Helper()
	if _, err := dbPool.Exec(ctx, sql, args...); err != nil {
		t.Fatalf("exec %q: %v", sql, err)
	}
}

func doCustomReq(t *testing.T, router http.Handler, method, path string, user *utils.AuthUser, body string, out interface{}) (int, string) {
	t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	if user != nil {
		req.Header.Set("X-CSRF-Token", user.CSRFToken)
		req = req.WithContext(utils.WithAuthUser(req.Context(), user))
	}
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	txt := rec.Body.String()
	if out != nil && rec.Code >= 200 && rec.Code < 300 && strings.TrimSpace(txt) != "" {
		if err := json.Unmarshal([]byte(txt), out); err != nil {
			t.Fatalf("decode %s %s response %q: %v", method, path, txt, err)
		}
	}
	return rec.Code, txt
}

func waitCustomRunTerminal(t *testing.T, router http.Handler, targetID, scanID string, user *utils.AuthUser) utils.CustomToolRunRecord {
	t.Helper()
	var detail utils.CustomToolRunRecord
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		code, _ := doCustomReq(t, router, http.MethodGet, "/scopetarget/"+targetID+"/custom-tools/runs/"+scanID, user, "", &detail)
		if code == http.StatusOK && detail.Status != "pending" && detail.Status != "running" {
			return detail
		}
		time.Sleep(30 * time.Millisecond)
	}
	t.Fatalf("custom run %s did not reach terminal state (last=%q)", scanID, detail.Status)
	return detail
}

func TestCustomToolsFeatureSwitchOffReturns404(t *testing.T) {
	ctx := openToolScanTestDB(t)
	t.Setenv("ARS0N_CUSTOM_TOOLS", "")
	router := buildRouter()
	admin := createCustomTestUser(t, ctx, "admin", "session", nil)

	for _, tc := range []struct {
		method string
		path   string
	}{
		{http.MethodGet, "/custom-tools"},
		{http.MethodPost, "/custom-tools"},
		{http.MethodPost, "/custom-tools/lookup"},
		{http.MethodPost, "/custom-tools/test"},
		{http.MethodGet, "/custom-steps"},
		{http.MethodPost, "/custom-steps"},
		{http.MethodPost, "/scopetarget/" + uuid.New().String() + "/custom-tools/" + uuid.New().String() + "/run"},
		{http.MethodGet, "/scopetarget/" + uuid.New().String() + "/custom-tools/runs"},
		{http.MethodGet, "/scopetarget/" + uuid.New().String() + "/custom-tools/runs/" + uuid.New().String()},
	} {
		code, _ := doCustomReq(t, router, tc.method, tc.path, admin, `{}`, nil)
		if code != http.StatusNotFound {
			t.Errorf("%s %s with ARS0N_CUSTOM_TOOLS unset = %d, want 404", tc.method, tc.path, code)
		}
	}
}

func TestCustomToolsRightsScopeProgressConsolidationAndBundleRoundTrip(t *testing.T) {
	ctx := openToolScanTestDB(t)
	t.Setenv("ARS0N_CUSTOM_TOOLS", "1")
	router := buildRouter()

	admin := createCustomTestUser(t, ctx, "admin", "session", nil)
	member := createCustomTestUser(t, ctx, "member", "session", nil)
	viewer := createCustomTestUser(t, ctx, "member", "session", nil)
	outsider := createCustomTestUser(t, ctx, "member", "session", nil)
	mcpRead := &utils.AuthUser{
		ID: member.ID, Email: member.Email, Role: "member",
		AuthMethod: "token", TokenClientType: "mcp", TokenScopes: []string{"mcp:read"},
	}
	mcpHunt := &utils.AuthUser{
		ID: member.ID, Email: member.Email, Role: "member",
		AuthMethod: "token", TokenClientType: "mcp", TokenScopes: []string{"mcp:read", "mcp:hunt"},
	}
	adminMCP := &utils.AuthUser{
		ID: admin.ID, Email: admin.Email, Role: "admin",
		AuthMethod: "token", TokenClientType: "mcp", TokenScopes: []string{"mcp:read", "mcp:hunt", "mcp:secrets"},
	}

	// 1. Create custom tool: viewer, member, and even admin MCP token get 403? Wait: check routePolicy for admin MCP vs member/viewer.
	toolBody := `{
		"format":"ars0n-tool","version":1,
		"name":"tlsx-northwind",
		"about":"Reads certificate SANs.",
		"image":"` + testTLSXImageSpec + `",
		"takes":"subdomains","gives":"subdomains","feed":"file",
		"command":"-l {targets} -san -silent -p {port}",
		"settings":[{"key":"port","label":"Port","kind":"text","default":"443"}],
		"read":{"mode":"lines"},"minutes":15
	}`
	if code, _ := doCustomReq(t, router, http.MethodPost, "/custom-tools", viewer, toolBody, nil); code != http.StatusForbidden {
		t.Fatalf("viewer POST /custom-tools = %d, want 403", code)
	}
	if code, _ := doCustomReq(t, router, http.MethodPost, "/custom-tools", member, toolBody, nil); code != http.StatusForbidden {
		t.Fatalf("member POST /custom-tools = %d, want 403", code)
	}
	if code, _ := doCustomReq(t, router, http.MethodPost, "/custom-tools", mcpHunt, toolBody, nil); code != http.StatusForbidden {
		t.Fatalf("member mcp:hunt POST /custom-tools = %d, want 403", code)
	}
	if code, _ := doCustomReq(t, router, http.MethodPost, "/custom-tools", adminMCP, toolBody, nil); code != http.StatusForbidden {
		t.Fatalf("admin mcp token POST /custom-tools = %d, want 403 (SessionOnly)", code)
	}
	if code, _ := doCustomReq(t, router, http.MethodPost, "/custom-tools/lookup", adminMCP, `{"image":"docker.io/library/alpine:3"}`, nil); code != http.StatusForbidden {
		t.Fatalf("admin mcp token POST /custom-tools/lookup = %d, want 403 (SessionOnly)", code)
	}
	if code, _ := doCustomReq(t, router, http.MethodPost, "/custom-tools/test", adminMCP, `{}`, nil); code != http.StatusForbidden {
		t.Fatalf("admin mcp token POST /custom-tools/test = %d, want 403 (SessionOnly)", code)
	}

	var createdTool utils.CustomToolRecord
	if code, txt := doCustomReq(t, router, http.MethodPost, "/custom-tools", admin, toolBody, &createdTool); code != http.StatusCreated {
		t.Fatalf("admin POST /custom-tools = %d %s", code, txt)
	}
	t.Cleanup(func() {
		_, _ = dbPool.Exec(context.Background(), `DELETE FROM custom_tools WHERE id = $1::uuid`, createdTool.ID)
	})

	// All signed-in users including MCP mcp:read can list custom tools.
	for _, u := range []*utils.AuthUser{admin, member, viewer, mcpRead} {
		if code, _ := doCustomReq(t, router, http.MethodGet, "/custom-tools", u, "", nil); code != http.StatusOK {
			t.Fatalf("GET /custom-tools as %s/%s = %d, want 200", u.Role, u.AuthMethod, code)
		}
	}

	// 2. Custom step template CRUD (admin only for write).
	stepTmplBody := `{"title":"Cert sweep","note":"Check SANs","tools":[{"tool_id":"` + createdTool.ID + `","settings":{"port":"443"}}]}`
	if code, _ := doCustomReq(t, router, http.MethodPost, "/custom-steps", member, stepTmplBody, nil); code != http.StatusForbidden {
		t.Fatalf("member POST /custom-steps = %d, want 403", code)
	}
	var stepTmpl utils.CustomStepTemplate
	if code, txt := doCustomReq(t, router, http.MethodPost, "/custom-steps", admin, stepTmplBody, &stepTmpl); code != http.StatusCreated {
		t.Fatalf("admin POST /custom-steps = %d %s", code, txt)
	}
	t.Cleanup(func() {
		_, _ = dbPool.Exec(context.Background(), `DELETE FROM custom_steps WHERE id = $1::uuid`, stepTmpl.ID)
	})
	if code, _ := doCustomReq(t, router, http.MethodPut, "/custom-steps/"+stepTmpl.ID, admin, `{"title":"Cert sweep v2","note":"Updated","tools":[{"tool_id":"`+createdTool.ID+`","settings":{"port":"8443"}}]}`, nil); code != http.StatusOK {
		t.Fatalf("admin PUT /custom-steps = %d, want 200", code)
	}
	if code, _ := doCustomReq(t, router, http.MethodDelete, "/custom-steps/"+stepTmpl.ID, admin, "", nil); code != http.StatusOK {
		t.Fatalf("admin DELETE /custom-steps = %d, want 200", code)
	}

	// 3. Create Wildcard custom workflow containing a custom step with createdTool.
	wfBody := `{"name":"Northwind Cert Workflow","base":"wildcard","steps":[
		{"id":"subdomain-scraping"},
		{"id":"cert-names","kind":"custom","title":"Certificate names","note":"Check SANs.","tools":[{"tool_id":"` + createdTool.ID + `","settings":{"port":"8443"}}]},
		{"id":"consolidate-round-1"}
	]}`
	var wfOut struct {
		ID string `json:"id"`
	}
	if code, txt := doCustomReq(t, router, http.MethodPost, "/workflows", admin, wfBody, &wfOut); code != http.StatusCreated {
		t.Fatalf("create workflow = %d %s", code, txt)
	}
	t.Cleanup(func() {
		_, _ = dbPool.Exec(context.Background(), `DELETE FROM custom_workflows WHERE id = $1::uuid`, wfOut.ID)
	})

	// Workflow import containing custom tools: member gets 403, admin succeeds.
	importPayload := `{"format":"ars0n-workflow","version":2,"name":"Imported Cert WF","base":"wildcard","steps":[
		{"id":"cert-imp","kind":"custom","title":"Imported cert step","tools":[{"tool_id":"` + createdTool.ID + `","settings":{"port":"443"}}]}
	]}`
	if code, txt := doCustomReq(t, router, http.MethodPost, "/workflows/import", member, importPayload, nil); code != http.StatusForbidden {
		t.Fatalf("member import workflow with custom tool = %d (%s), want 403", code, txt)
	}
	var importedWf struct {
		Workflow struct {
			ID string `json:"id"`
		} `json:"workflow"`
	}
	if code, txt := doCustomReq(t, router, http.MethodPost, "/workflows/import", admin, importPayload, &importedWf); code != http.StatusCreated {
		t.Fatalf("admin import workflow with custom tool = %d %s, want 201", code, txt)
	}
	t.Cleanup(func() {
		if importedWf.Workflow.ID != "" {
			_, _ = dbPool.Exec(context.Background(), `DELETE FROM custom_workflows WHERE id = $1::uuid`, importedWf.Workflow.ID)
		}
	})

	// 4. Delete tool while referenced in workflows -> 409 naming the workflows!
	var conflict struct {
		Error     string   `json:"error"`
		Message   string   `json:"message"`
		Workflows []string `json:"workflows"`
	}
	if code, txt := doCustomReq(t, router, http.MethodDelete, "/custom-tools/"+createdTool.ID, admin, "", nil); code != http.StatusConflict {
		t.Fatalf("DELETE in-use tool = %d %s, want 409", code, txt)
	} else {
		_ = json.Unmarshal([]byte(txt), &conflict)
	}
	if !strings.Contains(conflict.Message, "Northwind Cert Workflow") {
		t.Fatalf("409 message did not name workflow: %+v", conflict)
	}

	// 5. Create restricted Wildcard scope target (*.northwind.example) assigned to wfOut.ID.
	targetID := uuid.New().String()
	mustExec(t, ctx, `
		INSERT INTO scope_targets (id, type, mode, scope_target, active, visibility, created_by, workflow_id)
		VALUES ($1::uuid, 'Wildcard', 'Passive', '*.northwind.example', false, 'restricted', $2::uuid, $3::uuid)`,
		targetID, admin.ID, wfOut.ID)
	t.Cleanup(func() {
		_, _ = dbPool.Exec(context.Background(), `DELETE FROM scope_targets WHERE id = $1::uuid`, targetID)
	})
	mustExec(t, ctx, `INSERT INTO scope_target_members (scope_target_id, user_id, access_role) VALUES ($1::uuid, $2::uuid, 'editor'), ($1::uuid, $3::uuid, 'viewer')`, targetID, member.ID, viewer.ID)

	// Seed consolidated_subdomains: one in-scope, one out-of-scope, one starting with '-', one excluded by rule.
	mustExec(t, ctx, `
		INSERT INTO consolidated_subdomains (scope_target_id, subdomain)
		VALUES ($1::uuid, 'api.northwind.example'), ($1::uuid, 'evil.other.invalid'), ($1::uuid, '-bad.northwind.example'), ($1::uuid, 'out.northwind.example')`, targetID)
	mustExec(t, ctx, `
		INSERT INTO scope_rules (scope_target_id, effect, kind, value, blast, canonical, source)
		VALUES ($1::uuid, 'deny', 'host', 'out.northwind.example', 'narrow', 'deny:host:out.northwind.example', 'operator')`, targetID)

	stepKey := "custom/" + wfOut.ID + "/cert-names/" + createdTool.Slug

	// 6. Rights checks:
	if code, _ := doCustomReq(t, router, http.MethodPost, "/scopetarget/"+targetID+"/custom-tools/"+createdTool.ID+"/run", viewer, `{"step_key":"`+stepKey+`"}`, nil); code != http.StatusForbidden {
		t.Fatalf("viewer run = %d, want 403", code)
	}
	if code, _ := doCustomReq(t, router, http.MethodPost, "/scopetarget/"+targetID+"/custom-tools/"+createdTool.ID+"/run", outsider, `{"step_key":"`+stepKey+`"}`, nil); code != http.StatusForbidden {
		t.Fatalf("outsider run = %d, want 403", code)
	}
	if code, _ := doCustomReq(t, router, http.MethodGet, "/scopetarget/"+targetID+"/custom-tools/runs", outsider, "", nil); code != http.StatusForbidden {
		t.Fatalf("outsider list runs = %d, want 403", code)
	}
	if code, _ := doCustomReq(t, router, http.MethodPost, "/scopetarget/"+targetID+"/custom-tools/"+createdTool.ID+"/run", mcpRead, `{"step_key":"`+stepKey+`"}`, nil); code != http.StatusForbidden {
		t.Fatalf("mcp:read run = %d, want 403", code)
	}
	if code, _ := doCustomReq(t, router, http.MethodGet, "/scopetarget/"+targetID+"/custom-tools/runs", mcpRead, "", nil); code != http.StatusOK {
		t.Fatalf("mcp:read list runs = %d, want 200", code)
	}
	// Tool not in the named step -> 403.
	if code, _ := doCustomReq(t, router, http.MethodPost, "/scopetarget/"+targetID+"/custom-tools/"+createdTool.ID+"/run", mcpHunt, `{"step_key":"wildcard/subdomain-scraping/own-`+createdTool.Slug+`"}`, nil); code != http.StatusForbidden {
		t.Fatalf("tool not in step = %d, want 403", code)
	}

	// 7. Intercept broker run: test Try it first (must write ZERO rows to DB!).
	var mu sync.Mutex
	var capturedReqs []utils.BrokerCustomRunReq
	nextExit := 0
	nextStdout := "cert-new.northwind.example\r\nignored.other.invalid\n"
	nextStderr := ""
	restore := utils.SetBrokerCustomHooksForTest(nil, func(ctx context.Context, req utils.BrokerCustomRunReq, onOut, onErr func([]byte)) (int, error) {
		mu.Lock()
		capturedReqs = append(capturedReqs, req)
		ec, so, se := nextExit, nextStdout, nextStderr
		mu.Unlock()
		if so != "" {
			onOut([]byte(so))
		}
		if se != "" {
			onErr([]byte(se))
		}
		return ec, nil
	})
	defer restore()

	var tryOut utils.CustomToolTryResult
	tryReq := `{"spec":` + toolBody + `,"scope_target_id":"` + targetID + `"}`
	if code, txt := doCustomReq(t, router, http.MethodPost, "/custom-tools/test", admin, tryReq, &tryOut); code != http.StatusOK {
		t.Fatalf("POST /custom-tools/test = %d %s", code, txt)
	}
	if len(tryOut.ParsedItems) != 2 || len(tryOut.InputsUsed) != 1 || tryOut.InputsUsed[0] != "api.northwind.example" {
		t.Fatalf("unexpected Try it result: %+v", tryOut)
	}
	var runsAfterTry int
	_ = dbPool.QueryRow(ctx, `SELECT COUNT(*) FROM custom_tool_runs WHERE scope_target_id = $1::uuid`, targetID).Scan(&runsAfterTry)
	if runsAfterTry != 0 {
		t.Fatalf("Try it wrote %d rows to custom_tool_runs, want 0", runsAfterTry)
	}

	// 8. Real run via MCP mcp:hunt token: verify scope filtering, port=8443, and output consolidation.
	var runResp struct {
		ScanID string `json:"scan_id"`
	}
	if code, txt := doCustomReq(t, router, http.MethodPost, "/scopetarget/"+targetID+"/custom-tools/"+createdTool.ID+"/run", mcpHunt, `{"step_key":"`+stepKey+`"}`, &runResp); code != http.StatusAccepted {
		t.Fatalf("mcp:hunt run = %d %s, want 202", code, txt)
	}
	runDetail := waitCustomRunTerminal(t, router, targetID, runResp.ScanID, viewer)
	if runDetail.Status != "success" {
		t.Fatalf("run status = %q err=%q, want success", runDetail.Status, runDetail.Error)
	}

	mu.Lock()
	lastReq := capturedReqs[len(capturedReqs)-1]
	mu.Unlock()
	decodedFile, _ := base64.StdEncoding.DecodeString(lastReq.FileB64)
	if strings.TrimSpace(string(decodedFile)) != "api.northwind.example" {
		t.Fatalf("targets file sent to container = %q, want ONLY in-scope 'api.northwind.example'", string(decodedFile))
	}
	if !strings.Contains(strings.Join(lastReq.Args, " "), "-p 8443") {
		t.Fatalf("step settings port=8443 missing from args: %v", lastReq.Args)
	}

	// ConsolidateSubdomains picks up cert-new.northwind.example and ignores ignored.other.invalid.
	subs, err := utils.ConsolidateSubdomains(targetID)
	if err != nil {
		t.Fatalf("ConsolidateSubdomains: %v", err)
	}
	joinedSubs := strings.Join(subs, ",")
	if !strings.Contains(joinedSubs, "cert-new.northwind.example") {
		t.Errorf("consolidated subdomains missing cert-new.northwind.example: %v", subs)
	}
	if strings.Contains(joinedSubs, "ignored.other.invalid") {
		t.Errorf("consolidated subdomains leaked out-of-domain host: %v", subs)
	}
	if len(runDetail.Items) != 2 {
		t.Errorf("raw custom_tool_items should preserve all printed results without filtering, got %v", runDetail.Items)
	}

	// 9. Progress counts the custom step as 100% done; manual mark "done" refused, "skipped" allowed.
	var prog utils.TargetProgress
	if code, txt := doCustomReq(t, router, http.MethodGet, "/scopetarget/"+targetID+"/progress", viewer, "", &prog); code != http.StatusOK {
		t.Fatalf("GET progress = %d %s", code, txt)
	}
	foundDone := false
	for _, lp := range prog.Lessons {
		if lp.Path == "cert-names" && lp.State == "done" && lp.Percent == 100 {
			foundDone = true
		}
	}
	if !foundDone {
		t.Fatalf("expected cert-names lesson done 100%%, got lessons: %+v", prog.Lessons)
	}
	if code, _ := doCustomReq(t, router, http.MethodPut, "/scopetarget/"+targetID+"/progress/marks", member, `{"step":"`+stepKey+`","state":"done"}`, nil); code != http.StatusBadRequest {
		t.Fatalf("PUT mark done on tool step = %d, want 400", code)
	}
	if code, _ := doCustomReq(t, router, http.MethodPut, "/scopetarget/"+targetID+"/progress/marks", member, `{"step":"`+stepKey+`","state":"skipped"}`, nil); code != http.StatusOK {
		t.Fatalf("PUT mark skipped on tool step = %d, want 200", code)
	}

	// 10. Export, delete, and re-import target via .rs0n bundle -> runs & items survive with tool_id emptied!
	exportReq := httptest.NewRequest(http.MethodPost, "/api/database-export", strings.NewReader(`{"scope_target_ids":["`+targetID+`"],"redact_secrets":true}`))
	exportReq.Header.Set("Content-Type", "application/json")
	exportReq.Header.Set("X-CSRF-Token", admin.CSRFToken)
	exportReq = exportReq.WithContext(utils.WithAuthUser(exportReq.Context(), admin))
	exportRec := httptest.NewRecorder()
	router.ServeHTTP(exportRec, exportReq)
	if exportRec.Code != http.StatusOK {
		t.Fatalf("export bundle = %d %s", exportRec.Code, exportRec.Body.String())
	}
	bundleBytes := exportRec.Body.Bytes()

	if _, err := dbPool.Exec(ctx, `DELETE FROM scope_targets WHERE id = $1::uuid`, targetID); err != nil {
		t.Fatal(err)
	}

	var mpBuf bytes.Buffer
	mpWriter := multipart.NewWriter(&mpBuf)
	fw, err := mpWriter.CreateFormFile("file", "northwind-export.rs0n")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fw.Write(bundleBytes); err != nil {
		t.Fatal(err)
	}
	if err := mpWriter.Close(); err != nil {
		t.Fatal(err)
	}
	impReq := httptest.NewRequest(http.MethodPost, "/api/database-import", &mpBuf)
	impReq.Header.Set("Content-Type", mpWriter.FormDataContentType())
	impReq.Header.Set("X-CSRF-Token", admin.CSRFToken)
	impReq = impReq.WithContext(utils.WithAuthUser(impReq.Context(), admin))
	impRec := httptest.NewRecorder()
	router.ServeHTTP(impRec, impReq)
	if impRec.Code != http.StatusOK {
		t.Fatalf("import bundle = %d %s", impRec.Code, impRec.Body.String())
	}

	var restoredToolID *string
	var restoredItems int
	if err := dbPool.QueryRow(ctx, `SELECT tool_id::text FROM custom_tool_runs WHERE scan_id = $1::uuid`, runResp.ScanID).Scan(&restoredToolID); err != nil {
		t.Fatalf("restored custom_tool_runs missing after bundle import: %v", err)
	}
	if restoredToolID != nil {
		t.Errorf("restored tool_id = %q, want NULL (emptied on import)", *restoredToolID)
	}
	if err := dbPool.QueryRow(ctx, `SELECT COUNT(*) FROM custom_tool_items WHERE scan_id = $1::uuid`, runResp.ScanID).Scan(&restoredItems); err != nil || restoredItems != 2 {
		t.Errorf("restored custom_tool_items count = %d (err=%v), want 2", restoredItems, err)
	}

	// 11. Zero results on exit 1 with empty stderr -> success & counts as done; cancelled -> does NOT count as done.
	zeroTargetID := uuid.New().String()
	mustExec(t, ctx, `INSERT INTO scope_targets (id, type, mode, scope_target, active, visibility, created_by, workflow_id) VALUES ($1::uuid, 'Wildcard', 'Passive', '*.zero.northwind.example', false, 'workspace', $2::uuid, $3::uuid)`, zeroTargetID, admin.ID, wfOut.ID)
	t.Cleanup(func() { _, _ = dbPool.Exec(context.Background(), `DELETE FROM scope_targets WHERE id = $1::uuid`, zeroTargetID) })
	mustExec(t, ctx, `INSERT INTO consolidated_subdomains (scope_target_id, subdomain) VALUES ($1::uuid, 'app.zero.northwind.example')`, zeroTargetID)

	// Insert a cancelled run row directly -> must NOT count as done!
	mustExec(t, ctx, `
		INSERT INTO custom_tool_runs (scan_id, scope_target_id, tool_id, tool_slug, tool_name, tool_version, step_key, image, command, gives, status, finished_at)
		VALUES ($1::uuid, $2::uuid, $3::uuid, $4, $5, 1, $6, $7, '[]'::jsonb, 'subdomains', 'cancelled', NOW())`,
		uuid.New().String(), zeroTargetID, createdTool.ID, createdTool.Slug, createdTool.Spec.Name, stepKey, createdTool.Image)
	var progCancelled utils.TargetProgress
	doCustomReq(t, router, http.MethodGet, "/scopetarget/"+zeroTargetID+"/progress", admin, "", &progCancelled)
	for _, lp := range progCancelled.Lessons {
		if lp.Path == "cert-names" && lp.State == "done" {
			t.Fatalf("cancelled custom tool run must NOT mark lesson done: %+v", lp)
		}
	}

	// Run returning exit 1 with empty stdout and empty stderr -> success with 0 results -> counts as done!
	mu.Lock()
	nextExit = 1
	nextStdout = ""
	nextStderr = ""
	mu.Unlock()
	var zeroRun struct {
		ScanID string `json:"scan_id"`
	}
	if code, txt := doCustomReq(t, router, http.MethodPost, "/scopetarget/"+zeroTargetID+"/custom-tools/"+createdTool.ID+"/run", admin, `{"step_key":"`+stepKey+`"}`, &zeroRun); code != http.StatusAccepted {
		t.Fatalf("zero run start = %d %s", code, txt)
	}
	zeroDetail := waitCustomRunTerminal(t, router, zeroTargetID, zeroRun.ScanID, admin)
	if zeroDetail.Status != "success" || zeroDetail.ItemCount != 0 {
		t.Fatalf("exit 1 + empty stderr status=%q items=%d, want success + 0", zeroDetail.Status, zeroDetail.ItemCount)
	}
	var progZero utils.TargetProgress
	doCustomReq(t, router, http.MethodGet, "/scopetarget/"+zeroTargetID+"/progress", admin, "", &progZero)
	zeroDone := false
	for _, lp := range progZero.Lessons {
		if lp.Path == "cert-names" && lp.State == "done" && lp.Percent == 100 {
			zeroDone = true
		}
	}
	if !zeroDone {
		t.Fatalf("zero-result success run must count as done: %+v", progZero.Lessons)
	}

	// 12. All targets out of scope -> NO container started!
	mustExec(t, ctx, `UPDATE scope_targets SET workflow_id = $2::uuid WHERE id = $1::uuid`, targetID, wfOut.ID)
	mustExec(t, ctx, `DELETE FROM consolidated_subdomains WHERE scope_target_id = $1::uuid`, targetID)
	mustExec(t, ctx, `INSERT INTO consolidated_subdomains (scope_target_id, subdomain) VALUES ($1::uuid, 'out.northwind.example')`, targetID)

	mu.Lock()
	callsBefore := len(capturedReqs)
	mu.Unlock()
	var oosRun struct {
		ScanID string `json:"scan_id"`
	}
	if code, txt := doCustomReq(t, router, http.MethodPost, "/scopetarget/"+targetID+"/custom-tools/"+createdTool.ID+"/run", admin, `{"step_key":"`+stepKey+`"}`, &oosRun); code != http.StatusAccepted {
		t.Fatalf("oos run start = %d %s", code, txt)
	}
	oosDetail := waitCustomRunTerminal(t, router, targetID, oosRun.ScanID, admin)
	mu.Lock()
	callsAfter := len(capturedReqs)
	mu.Unlock()
	if callsAfter != callsBefore {
		t.Fatalf("container was started even though all targets were out of scope (%d -> %d)", callsBefore, callsAfter)
	}
	if oosDetail.Status != "error" || oosDetail.Error == "" {
		t.Fatalf("expected NothingInScope error status, got status=%q error=%q", oosDetail.Status, oosDetail.Error)
	}
}

func TestCustomToolsConsolidationAcrossAllWorkflowTypes(t *testing.T) {
	ctx := openToolScanTestDB(t)
	t.Setenv("ARS0N_CUSTOM_TOOLS", "1")
	router := buildRouter()
	admin := createCustomTestUser(t, ctx, "admin", "session", nil)

	createTool := func(name, takes, gives string) utils.CustomToolRecord {
		body := fmt.Sprintf(`{
			"format":"ars0n-tool","version":1,
			"name":%q,"about":"Test tool",
			"image":%q,
			"takes":%q,"gives":%q,"feed":"file",
			"command":"-l {targets}",
			"read":{"mode":"lines"},"minutes":10
		}`, name, testTLSXImageSpec, takes, gives)
		var rec utils.CustomToolRecord
		if code, txt := doCustomReq(t, router, http.MethodPost, "/custom-tools", admin, body, &rec); code != http.StatusCreated {
			t.Fatalf("create tool %s: %d %s", name, code, txt)
		}
		t.Cleanup(func() { _, _ = dbPool.Exec(context.Background(), `DELETE FROM custom_tools WHERE id = $1::uuid`, rec.ID) })
		return rec
	}

	// 1. Company network_ranges and root_domains.
	netTool := createTool("nw-cidrs-"+uuid.New().String()[:6], "target", "network_ranges")
	domTool := createTool("nw-roots-"+uuid.New().String()[:6], "target", "root_domains")
	compWfBody := fmt.Sprintf(`{"name":"Company Custom WF","base":"company","steps":[
		{"id":"asn-ranges","own_tools":[{"tool_id":%q},{"tool_id":%q}]}
	]}`, netTool.ID, domTool.ID)
	var compWf struct{ ID string `json:"id"` }
	if code, txt := doCustomReq(t, router, http.MethodPost, "/workflows", admin, compWfBody, &compWf); code != http.StatusCreated {
		t.Fatalf("create company wf: %d %s", code, txt)
	}
	t.Cleanup(func() { _, _ = dbPool.Exec(context.Background(), `DELETE FROM custom_workflows WHERE id = $1::uuid`, compWf.ID) })

	compTargetID := uuid.New().String()
	mustExec(t, ctx, `INSERT INTO scope_targets (id, type, mode, scope_target, active, visibility, created_by, workflow_id) VALUES ($1::uuid, 'Company', 'Passive', 'Northwind Group', false, 'workspace', $2::uuid, $3::uuid)`, compTargetID, admin.ID, compWf.ID)
	t.Cleanup(func() { _, _ = dbPool.Exec(context.Background(), `DELETE FROM scope_targets WHERE id = $1::uuid`, compTargetID) })

	var nextOut string
	restore := utils.SetBrokerCustomHooksForTest(nil, func(ctx context.Context, req utils.BrokerCustomRunReq, onOut, onErr func([]byte)) (int, error) {
		onOut([]byte(nextOut))
		return 0, nil
	})
	defer restore()

	nextOut = "203.0.113.0/24\nnot-a-cidr\n"
	var netRun struct{ ScanID string `json:"scan_id"` }
	if code, txt := doCustomReq(t, router, http.MethodPost, "/scopetarget/"+compTargetID+"/custom-tools/"+netTool.ID+"/run", admin, `{"step_key":"company/asn-ranges/own-`+netTool.Slug+`"}`, &netRun); code != http.StatusAccepted {
		t.Fatalf("run netTool: %d %s", code, txt)
	}
	waitCustomRunTerminal(t, router, compTargetID, netRun.ScanID, admin)

	ranges, err := utils.ConsolidateNetworkRanges(compTargetID)
	if err != nil {
		t.Fatalf("ConsolidateNetworkRanges: %v", err)
	}
	foundCIDR := false
	for _, r := range ranges {
		if r.CIDRBlock == "203.0.113.0/24" && r.Source == "own:"+netTool.Slug {
			foundCIDR = true
		}
	}
	if !foundCIDR {
		t.Errorf("expected 203.0.113.0/24 from own:%s, got %+v", netTool.Slug, ranges)
	}

	nextOut = "northwind-labs.example\n"
	var domRun struct{ ScanID string `json:"scan_id"` }
	if code, txt := doCustomReq(t, router, http.MethodPost, "/scopetarget/"+compTargetID+"/custom-tools/"+domTool.ID+"/run", admin, `{"step_key":"company/asn-ranges/own-`+domTool.Slug+`"}`, &domRun); code != http.StatusAccepted {
		t.Fatalf("run domTool: %d %s", code, txt)
	}
	waitCustomRunTerminal(t, router, compTargetID, domRun.ScanID, admin)

	roots, err := utils.ConsolidateCompanyDomains(compTargetID)
	if err != nil {
		t.Fatalf("ConsolidateCompanyDomains: %v", err)
	}
	if !strings.Contains(strings.Join(roots, ","), "northwind-labs.example") {
		t.Errorf("expected northwind-labs.example in consolidated company domains, got %v", roots)
	}

	// 2. Wildcard live_web_servers -> target_urls ON CONFLICT DO NOTHING preserves existing metadata.
	liveTool := createTool("nw-live-"+uuid.New().String()[:6], "subdomains", "live_web_servers")
	wcWfBody := fmt.Sprintf(`{"name":"WC Live WF","base":"wildcard","steps":[
		{"id":"live-custom","kind":"custom","title":"Live probe","tools":[{"tool_id":%q}]}
	]}`, liveTool.ID)
	var wcWf struct{ ID string `json:"id"` }
	doCustomReq(t, router, http.MethodPost, "/workflows", admin, wcWfBody, &wcWf)
	t.Cleanup(func() { _, _ = dbPool.Exec(context.Background(), `DELETE FROM custom_workflows WHERE id = $1::uuid`, wcWf.ID) })

	wcTargetID := uuid.New().String()
	mustExec(t, ctx, `INSERT INTO scope_targets (id, type, mode, scope_target, active, visibility, created_by, workflow_id) VALUES ($1::uuid, 'Wildcard', 'Passive', '*.live.northwind.example', false, 'workspace', $2::uuid, $3::uuid)`, wcTargetID, admin.ID, wcWf.ID)
	t.Cleanup(func() { _, _ = dbPool.Exec(context.Background(), `DELETE FROM scope_targets WHERE id = $1::uuid`, wcTargetID) })
	mustExec(t, ctx, `INSERT INTO consolidated_subdomains (scope_target_id, subdomain) VALUES ($1::uuid, 'web.live.northwind.example')`, wcTargetID)
	mustExec(t, ctx, `INSERT INTO target_urls (url, scope_target_id, title, status_code) VALUES ('https://existing.live.northwind.example', $1::uuid, 'Original Title', 200)`, wcTargetID)

	nextOut = "https://existing.live.northwind.example\nhttps://new.live.northwind.example\nftp://skip.live.northwind.example\n"
	var liveRun struct{ ScanID string `json:"scan_id"` }
	if code, txt := doCustomReq(t, router, http.MethodPost, "/scopetarget/"+wcTargetID+"/custom-tools/"+liveTool.ID+"/run", admin, `{"step_key":"custom/`+wcWf.ID+`/live-custom/`+liveTool.Slug+`"}`, &liveRun); code != http.StatusAccepted {
		t.Fatalf("run liveTool: %d %s", code, txt)
	}
	waitCustomRunTerminal(t, router, wcTargetID, liveRun.ScanID, admin)

	var existingTitle string
	_ = dbPool.QueryRow(ctx, `SELECT title FROM target_urls WHERE scope_target_id = $1::uuid AND url = 'https://existing.live.northwind.example'`, wcTargetID).Scan(&existingTitle)
	if existingTitle != "Original Title" {
		t.Errorf("existing target_urls title was overwritten: %q", existingTitle)
	}
	var newCount, ftpCount int
	_ = dbPool.QueryRow(ctx, `SELECT COUNT(*) FROM target_urls WHERE scope_target_id = $1::uuid AND url = 'https://new.live.northwind.example'`, wcTargetID).Scan(&newCount)
	_ = dbPool.QueryRow(ctx, `SELECT COUNT(*) FROM target_urls WHERE scope_target_id = $1::uuid AND url LIKE 'ftp://%'`, wcTargetID).Scan(&ftpCount)
	if newCount != 1 || ftpCount != 0 {
		t.Errorf("target_urls newCount=%d (want 1), ftpCount=%d (want 0)", newCount, ftpCount)
	}

	// 3. URL endpoints -> consolidated_url_endpoints with own:<slug>, kept across re-consolidation!
	epTool := createTool("nw-ep-"+uuid.New().String()[:6], "target", "endpoints")
	urlWfBody := fmt.Sprintf(`{"name":"URL EP WF","base":"url","steps":[
		{"id":"ep-custom","kind":"custom","title":"Extra routes","tools":[{"tool_id":%q}]}
	]}`, epTool.ID)
	var urlWf struct{ ID string `json:"id"` }
	doCustomReq(t, router, http.MethodPost, "/workflows", admin, urlWfBody, &urlWf)
	t.Cleanup(func() { _, _ = dbPool.Exec(context.Background(), `DELETE FROM custom_workflows WHERE id = $1::uuid`, urlWf.ID) })

	urlTargetID := uuid.New().String()
	mustExec(t, ctx, `INSERT INTO scope_targets (id, type, mode, scope_target, active, visibility, created_by, workflow_id) VALUES ($1::uuid, 'URL', 'Passive', 'https://app.northwind.example', false, 'workspace', $2::uuid, $3::uuid)`, urlTargetID, admin.ID, urlWf.ID)
	t.Cleanup(func() { _, _ = dbPool.Exec(context.Background(), `DELETE FROM scope_targets WHERE id = $1::uuid`, urlTargetID) })

	nextOut = "https://app.northwind.example/api/v2/orders?status=open\n"
	var epRun struct{ ScanID string `json:"scan_id"` }
	if code, txt := doCustomReq(t, router, http.MethodPost, "/scopetarget/"+urlTargetID+"/custom-tools/"+epTool.ID+"/run", admin, `{"step_key":"custom/`+urlWf.ID+`/ep-custom/`+epTool.Slug+`"}`, &epRun); code != http.StatusAccepted {
		t.Fatalf("run epTool: %d %s", code, txt)
	}
	waitCustomRunTerminal(t, router, urlTargetID, epRun.ScanID, admin)

	var epSources []string
	if err := dbPool.QueryRow(ctx, `SELECT sources FROM consolidated_url_endpoints WHERE scope_target_id = $1::uuid AND url LIKE '%/api/v2/orders%'`, urlTargetID).Scan(&epSources); err != nil {
		t.Fatalf("direct gift endpoint missing in consolidated_url_endpoints: %v", err)
	}
	if !strings.Contains(strings.Join(epSources, ","), "own:"+epTool.Slug) {
		t.Errorf("endpoint sources = %v, want own:%s", epSources, epTool.Slug)
	}

	// Trigger full URL endpoint consolidation and confirm own:<slug> survives!
	var consResp struct{ ScanID string `json:"scan_id"` }
	if code, txt := doCustomReq(t, router, http.MethodPost, "/consolidated-endpoints/"+urlTargetID+"/consolidate", admin, `{}`, &consResp); code != http.StatusAccepted && code != http.StatusOK {
		t.Fatalf("POST /consolidated-endpoints/%s/consolidate = %d %s", urlTargetID, code, txt)
	}
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		var st string
		_ = dbPool.QueryRow(ctx, `SELECT status FROM endpoint_consolidation_scans WHERE scan_id = $1::uuid`, consResp.ScanID).Scan(&st)
		if st == "success" || st == "error" {
			break
		}
		time.Sleep(40 * time.Millisecond)
	}
	var epSourcesAfter []string
	if err := dbPool.QueryRow(ctx, `SELECT sources FROM consolidated_url_endpoints WHERE scope_target_id = $1::uuid AND url LIKE '%/api/v2/orders%'`, urlTargetID).Scan(&epSourcesAfter); err != nil {
		t.Fatalf("custom-tool endpoint disappeared after re-consolidation: %v", err)
	}
	if !strings.Contains(strings.Join(epSourcesAfter, ","), "own:"+epTool.Slug) {
		t.Errorf("endpoint sources after re-consolidation = %v, want own:%s", epSourcesAfter, epTool.Slug)
	}
}
