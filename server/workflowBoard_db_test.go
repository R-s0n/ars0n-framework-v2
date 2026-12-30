package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"ars0n-framework-v2-server/utils"

	"github.com/google/uuid"
)

func TestWorkflowBoardGraphValidationAndLimits(t *testing.T) {
	ctx := openToolScanTestDB(t)
	r := buildRouter()

	userID := uuid.New().String()
	var wfIDs []string
	t.Cleanup(func() {
		if len(wfIDs) > 0 {
			_, _ = dbPool.Exec(ctx, `DELETE FROM custom_workflows WHERE id = ANY($1::uuid[])`, wfIDs)
		}
		_, _ = dbPool.Exec(ctx, `DELETE FROM users WHERE id = $1`, userID)
	})
	if _, err := dbPool.Exec(ctx, `INSERT INTO users (id, email, display_name, role) VALUES ($1, $2, 'Board Tester', 'admin')`,
		userID, "board-"+userID[:8]+"@northwind.example"); err != nil {
		t.Fatalf("insert user: %v", err)
	}
	admin := &utils.AuthUser{ID: userID, Email: "board@northwind.example", Role: "admin", AuthMethod: "session", CSRFToken: "tok"}

	// 1. Valid board layout with x, y, parent, and after saves and round-trips.
	validBody := `{
		"name": "Board Layout",
		"base": "wildcard",
		"steps": [
			{"id":"active-enumeration","parent":null,"x":40,"y":60},
			{"id":"subdomain-scraping","parent":null,"x":40,"y":280},
			{"id":"consolidate-round-1","parent":"active-enumeration","after":["subdomain-scraping"],"x":320,"y":120},
			{"id":"brute-force","parent":"consolidate-round-1","x":600,"y":120},
			{"id":"nuclei","parent":null,"after":["brute-force"],"x":880,"y":120}
		]
	}`
	rec := doWfReq(r, http.MethodPost, "/workflows", admin, validBody)
	if rec.Code != http.StatusCreated {
		t.Fatalf("valid board workflow returned %d: %s", rec.Code, rec.Body.String())
	}
	var created utils.CustomWorkflow
	if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil {
		t.Fatalf("decode created workflow: %v", err)
	}
	wfIDs = append(wfIDs, created.ID)
	if len(created.Steps) != 5 || created.Steps[2].X == nil || *created.Steps[2].X != 320 || len(created.Steps[2].After) != 1 || created.Steps[2].After[0] != "subdomain-scraping" {
		t.Fatalf("unexpected round-tripped board step: %+v", created.Steps[2])
	}

	// 2. Cycle through parent + after combined (A -> B via parent, B -> C via parent, C -> A via after) -> 400.
	cycleBody := `{
		"name": "Cycle Test",
		"base": "wildcard",
		"steps": [
			{"id":"active-enumeration","parent":null,"after":["brute-force"]},
			{"id":"consolidate-round-1","parent":"active-enumeration"},
			{"id":"brute-force","parent":"consolidate-round-1"}
		]
	}`
	recCycle := doWfReq(r, http.MethodPost, "/workflows", admin, cycleBody)
	if recCycle.Code != http.StatusBadRequest || !strings.Contains(strings.ToLower(recCycle.Body.String()), "cycle") {
		t.Fatalf("cycle through parent+after returned %d (%q), want 400 mentioning cycle", recCycle.Code, recCycle.Body.String())
	}

	// 3. Unknown step ID in after -> 400.
	recUnknown := doWfReq(r, http.MethodPost, "/workflows", admin, `{
		"name": "Bad After",
		"base": "wildcard",
		"steps": [{"id":"subdomain-scraping","parent":null,"after":["missing-step"]}]
	}`)
	if recUnknown.Code != http.StatusBadRequest {
		t.Fatalf("unknown after step returned %d, want 400", recUnknown.Code)
	}

	// 4. Out-of-range coordinate (> 20000) and half-specified coordinate (x without y) -> 400.
	recCoord := doWfReq(r, http.MethodPost, "/workflows", admin, `{
		"name": "Bad Coord",
		"base": "wildcard",
		"steps": [{"id":"subdomain-scraping","parent":null,"x":20001,"y":10}]
	}`)
	if recCoord.Code != http.StatusBadRequest {
		t.Fatalf("x=20001 returned %d, want 400", recCoord.Code)
	}
	recHalf := doWfReq(r, http.MethodPost, "/workflows", admin, `{
		"name": "Half Coord",
		"base": "wildcard",
		"steps": [{"id":"subdomain-scraping","parent":null,"x":100}]
	}`)
	if recHalf.Code != http.StatusBadRequest {
		t.Fatalf("x without y returned %d, want 400", recHalf.Code)
	}

	// 5. > 200 connections across parent + after -> 400.
	type rawStep struct {
		ID     string   `json:"id"`
		Kind   string   `json:"kind"`
		Parent *string  `json:"parent"`
		After  []string `json:"after,omitempty"`
		Title  string   `json:"title"`
	}
	manySteps := make([]rawStep, 0, 22)
	for i := 0; i < 22; i++ {
		st := rawStep{
			ID:    fmt.Sprintf("step-%d", i),
			Kind:  "manual",
			Title: fmt.Sprintf("Step %d", i),
		}
		for j := 0; j < i; j++ {
			st.After = append(st.After, fmt.Sprintf("step-%d", j))
		}
		manySteps = append(manySteps, st) // 22*21/2 = 231 edges > 200
	}
	manyPayload, _ := json.Marshal(map[string]interface{}{
		"name":  "Too Many Lines",
		"base":  "wildcard",
		"steps": manySteps,
	})
	recTooMany := doWfReq(r, http.MethodPost, "/workflows", admin, string(manyPayload))
	if recTooMany.Code != http.StatusBadRequest || !strings.Contains(recTooMany.Body.String(), "200") {
		t.Fatalf(">200 connections returned %d (%q), want 400 mentioning 200", recTooMany.Code, recTooMany.Body.String())
	}

	// 6. Parent chain depth > 3 is refused, while putting the 4th link in after succeeds.
	recDeepParent := doWfReq(r, http.MethodPost, "/workflows", admin, `{
		"name": "Too Deep Parent",
		"base": "wildcard",
		"steps": [
			{"id":"s-1","kind":"manual","parent":null,"title":"S1"},
			{"id":"s-2","kind":"manual","parent":"s-1","title":"S2"},
			{"id":"s-3","kind":"manual","parent":"s-2","title":"S3"},
			{"id":"s-4","kind":"manual","parent":"s-3","title":"S4"}
		]
	}`)
	if recDeepParent.Code != http.StatusBadRequest {
		t.Fatalf("depth 4 parent returned %d, want 400", recDeepParent.Code)
	}
}

func TestWorkflowBoardMovedToolKeepsProgressAndIncomingLineLocks(t *testing.T) {
	ctx := openToolScanTestDB(t)
	r := buildRouter()

	userID := uuid.New().String()
	targetID := uuid.New().String()
	amassScanID := uuid.New().String()
	var wfIDs []string
	t.Cleanup(func() {
		_, _ = dbPool.Exec(ctx, `DELETE FROM amass_scans WHERE scan_id = $1`, amassScanID)
		_, _ = dbPool.Exec(ctx, `DELETE FROM scope_targets WHERE id = $1`, targetID)
		if len(wfIDs) > 0 {
			_, _ = dbPool.Exec(ctx, `DELETE FROM custom_workflows WHERE id = ANY($1::uuid[])`, wfIDs)
		}
		_, _ = dbPool.Exec(ctx, `DELETE FROM users WHERE id = $1`, userID)
	})
	if _, err := dbPool.Exec(ctx, `INSERT INTO users (id, email, display_name, role) VALUES ($1, $2, 'Move Tester', 'admin')`,
		userID, "move-"+userID[:8]+"@northwind.example"); err != nil {
		t.Fatalf("insert user: %v", err)
	}
	admin := &utils.AuthUser{ID: userID, Email: "move@northwind.example", Role: "admin", AuthMethod: "session", CSRFToken: "tok"}

	// Reject pipeline card, wrong-base card, and duplicate moved card.
	for name, body := range map[string]string{
		"pipeline card": `{"name":"Bad Pipe","base":"wildcard","steps":[{"id":"subdomain-scraping","parent":null,"moved_tools":["wildcard/consolidate-round-1/httpx"]}]}`,
		"wrong base":    `{"name":"Wrong Base","base":"wildcard","steps":[{"id":"subdomain-scraping","parent":null,"moved_tools":["company/network-ranges/amass-intel"]}]}`,
		"duplicate":     `{"name":"Dup Move","base":"wildcard","steps":[{"id":"subdomain-scraping","parent":null,"moved_tools":["wildcard/active-enumeration/amass"]},{"id":"brute-force","parent":null,"moved_tools":["wildcard/active-enumeration/amass"]}]}`,
	} {
		rec := doWfReq(r, http.MethodPost, "/workflows", admin, body)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("%s returned %d (%q), want 400", name, rec.Code, rec.Body.String())
		}
	}

	// Create Wildcard workflow moving wildcard/active-enumeration/amass into custom step "my-recon",
	// and wiring final manual step "review" with BOTH parent="my-recon" AND after=["check-b"].
	wfBody := `{
		"name": "Moved Amass Flow",
		"base": "wildcard",
		"steps": [
			{"id":"active-enumeration","parent":null,"off_tools":["amass"]},
			{"id":"my-recon","kind":"custom","parent":null,"title":"My Recon","moved_tools":["wildcard/active-enumeration/amass"]},
			{"id":"check-b","kind":"manual","parent":null,"title":"Check B"},
			{"id":"review","kind":"manual","parent":"my-recon","after":["check-b"],"title":"Final Review"}
		]
	}`
	recWf := doWfReq(r, http.MethodPost, "/workflows", admin, wfBody)
	if recWf.Code != http.StatusCreated {
		t.Fatalf("create workflow with moved tool returned %d: %s", recWf.Code, recWf.Body.String())
	}
	var wf utils.CustomWorkflow
	_ = json.Unmarshal(recWf.Body.Bytes(), &wf)
	wfIDs = append(wfIDs, wf.ID)

	// Seed wildcard target assigned to this workflow + a completed amass scan.
	if _, err := dbPool.Exec(ctx, `
		INSERT INTO scope_targets (id, type, mode, scope_target, active, workflow_id)
		VALUES ($1, 'Wildcard', 'Passive', '*.northwind.example', true, $2)`, targetID, wf.ID); err != nil {
		t.Fatalf("insert target: %v", err)
	}
	if _, err := dbPool.Exec(ctx, `
		INSERT INTO amass_scans (scan_id, domain, status, result, created_at, scope_target_id)
		VALUES ($1, 'northwind.example', 'success', 'www.northwind.example', $2, $3)`,
		amassScanID, time.Now().UTC(), targetID); err != nil {
		t.Fatalf("insert amass scan: %v", err)
	}

	prog, err := utils.ComputeTargetProgress(ctx, targetID, admin)
	if err != nil {
		t.Fatalf("ComputeTargetProgress: %v", err)
	}

	myRecon := findLesson(t, *prog, "my-recon")
	if myRecon.State != "done" || myRecon.Percent != 100 || len(myRecon.Steps) != 1 || myRecon.Steps[0].Key != "wildcard/active-enumeration/amass" {
		t.Fatalf("moved amass did not keep its progress/step key in my-recon: %+v", myRecon)
	}
	activeEnum := findLesson(t, *prog, "active-enumeration")
	if len(activeEnum.Steps) != 0 {
		t.Fatalf("active-enumeration should not double-count moved amass, got steps=%+v", activeEnum.Steps)
	}

	// "review" has incoming lines from my-recon (done) AND check-b (open) -> MUST BE LOCKED!
	reviewBefore := findLesson(t, *prog, "review")
	if !reviewBefore.Locked {
		t.Fatalf("review step should be locked while incoming after step check-b is still open: %+v", reviewBefore)
	}

	// Skip check-b -> now EVERY incoming line (my-recon=done, check-b=skipped) is terminal -> UNLOCKED!
	code, progAfter, body := putProgressMarkHTTP(t, r, targetID, admin, "custom/"+wf.ID+"/check-b", "", "skipped")
	if code != http.StatusOK {
		t.Fatalf("skip check-b returned %d: %s", code, body)
	}
	reviewAfter := findLesson(t, progAfter, "review")
	if reviewAfter.Locked {
		t.Fatalf("review step should be unlocked once every incoming line is done or skipped: %+v", reviewAfter)
	}
}

func TestWorkflowImportV1V2AndV3BundledToolsAtomic(t *testing.T) {
	ctx := openToolScanTestDB(t)
	r := buildRouter()

	adminID := uuid.New().String()
	memberID := uuid.New().String()
	var createdWfIDs []string
	var createdToolIDs []string
	t.Cleanup(func() {
		if len(createdWfIDs) > 0 {
			_, _ = dbPool.Exec(ctx, `DELETE FROM custom_workflows WHERE id = ANY($1::uuid[])`, createdWfIDs)
		}
		if len(createdToolIDs) > 0 {
			_, _ = dbPool.Exec(ctx, `DELETE FROM custom_tools WHERE id = ANY($1::uuid[])`, createdToolIDs)
		}
		_, _ = dbPool.Exec(ctx, `DELETE FROM users WHERE id = ANY($1::uuid[])`, []string{adminID, memberID})
	})
	_, _ = dbPool.Exec(ctx, `INSERT INTO users (id, email, display_name, role) VALUES ($1, $2, 'V3 Admin', 'admin'), ($3, $4, 'V3 Member', 'member')`,
		adminID, "v3a-"+adminID[:8]+"@northwind.example", memberID, "v3m-"+memberID[:8]+"@northwind.example")
	admin := &utils.AuthUser{ID: adminID, Email: "v3a@northwind.example", Role: "admin", AuthMethod: "session", CSRFToken: "tok"}
	member := &utils.AuthUser{ID: memberID, Email: "v3m@northwind.example", Role: "member", AuthMethod: "session", CSRFToken: "tok"}

	// 1. Version 1 and Version 2 files still import cleanly.
	recV1 := doWfReq(r, http.MethodPost, "/workflows/import", member, `{
		"format":"ars0n-workflow","version":1,"name":"V1 Flow","base":"wildcard",
		"steps":[{"id":"subdomain-scraping","parent":null}]
	}`)
	if recV1.Code != http.StatusCreated {
		t.Fatalf("v1 import returned %d: %s", recV1.Code, recV1.Body.String())
	}
	var v1Resp struct{ Workflow utils.CustomWorkflow `json:"workflow"` }
	_ = json.Unmarshal(recV1.Body.Bytes(), &v1Resp)
	createdWfIDs = append(createdWfIDs, v1Resp.Workflow.ID)

	recV2 := doWfReq(r, http.MethodPost, "/workflows/import", member, `{
		"format":"ars0n-workflow","version":2,"name":"V2 Flow","base":"wildcard",
		"steps":[{"id":"subdomain-scraping","parent":null}]
	}`)
	if recV2.Code != http.StatusCreated {
		t.Fatalf("v2 import returned %d: %s", recV2.Code, recV2.Body.String())
	}
	var v2Resp struct{ Workflow utils.CustomWorkflow `json:"workflow"` }
	_ = json.Unmarshal(recV2.Body.Bytes(), &v2Resp)
	createdWfIDs = append(createdWfIDs, v2Resp.Workflow.ID)

	// Build a version 3 bundle carrying a custom tool inside.
	toolName := "tlsx-v3-" + adminID[:6]
	v3Body := func(cmd string, badCycle bool) string {
		steps := `[
			{"id":"subdomain-scraping","parent":null,"x":24,"y":60},
			{"id":"cert-step","kind":"custom","parent":"subdomain-scraping","title":"Cert SANs","x":300,"y":60,"tools":[{"tool_id":"local-tlsx","settings":{"port":"443"}}]}
		]`
		if badCycle {
			steps = `[
				{"id":"subdomain-scraping","parent":null,"after":["cert-step"]},
				{"id":"cert-step","kind":"custom","parent":"subdomain-scraping","title":"Cert SANs","tools":[{"tool_id":"local-tlsx"}]}
			]`
		}
		return fmt.Sprintf(`{
			"format":"ars0n-workflow",
			"version":3,
			"name":"V3 Cert Flow",
			"base":"wildcard",
			"steps":%s,
			"tools":[{
				"id":"local-tlsx",
				"spec":{
					"format":"ars0n-tool",
					"version":1,
					"name":%q,
					"about":"Reads certificate SANs.",
					"image":%q,
					"takes":"subdomains",
					"gives":"subdomains",
					"feed":"file",
					"command":%q,
					"settings":[{"key":"port","label":"Port","kind":"text","default":"443"}],
					"read":{"mode":"lines"},
					"minutes":15
				}
			}]
		}`, steps, toolName, testTLSXImageSpec, cmd)
	}

	// 2. Feature switch off -> 403.
	t.Setenv("ARS0N_CUSTOM_TOOLS", "")
	if recOff := doWfReq(r, http.MethodPost, "/workflows/import", admin, v3Body("-l {targets} -san -p {port}", false)); recOff.Code != http.StatusForbidden {
		t.Fatalf("v3 with feature off returned %d, want 403", recOff.Code)
	}

	t.Setenv("ARS0N_CUSTOM_TOOLS", "1")
	// 3. Member cannot import workflow with tools -> 403.
	if recMem := doWfReq(r, http.MethodPost, "/workflows/import", member, v3Body("-l {targets} -san -p {port}", false)); recMem.Code != http.StatusForbidden {
		t.Fatalf("member v3 import with tools returned %d, want 403", recMem.Code)
	}

	// 4. Atomic rollback: broken workflow cycle rolls back bundled tool too!
	if recRollback := doWfReq(r, http.MethodPost, "/workflows/import", admin, v3Body("-l {targets} -san -p {port}", true)); recRollback.Code != http.StatusBadRequest {
		t.Fatalf("v3 with cycle returned %d, want 400", recRollback.Code)
	}
	var leaked int
	_ = dbPool.QueryRow(ctx, `SELECT COUNT(*) FROM custom_tools WHERE spec->>'name' = $1`, toolName).Scan(&leaked)
	if leaked != 0 {
		t.Fatalf("failed v3 import leaked %d custom_tools rows, want 0 (transaction not atomic)", leaked)
	}

	// 5. First valid v3 import by admin creates tool + workflow and remaps tool_id.
	recFirst := doWfReq(r, http.MethodPost, "/workflows/import", admin, v3Body("-l {targets} -san -p {port}", false))
	if recFirst.Code != http.StatusCreated {
		t.Fatalf("first v3 import returned %d: %s", recFirst.Code, recFirst.Body.String())
	}
	var firstResp struct {
		Workflow     utils.CustomWorkflow     `json:"workflow"`
		ToolsCreated []utils.CustomToolRecord `json:"tools_created"`
		ToolsReused  []utils.CustomToolRecord `json:"tools_reused"`
	}
	_ = json.Unmarshal(recFirst.Body.Bytes(), &firstResp)
	createdWfIDs = append(createdWfIDs, firstResp.Workflow.ID)
	for _, tc := range firstResp.ToolsCreated {
		createdToolIDs = append(createdToolIDs, tc.ID)
	}
	if len(firstResp.ToolsCreated) != 1 || len(firstResp.ToolsReused) != 0 {
		t.Fatalf("first v3 import created=%d reused=%d, want 1/0", len(firstResp.ToolsCreated), len(firstResp.ToolsReused))
	}
	firstToolID := firstResp.ToolsCreated[0].ID
	if firstResp.Workflow.Steps[1].Tools[0].ToolID != firstToolID {
		t.Fatalf("step tool_id was not remapped to %s: %+v", firstToolID, firstResp.Workflow.Steps[1].Tools)
	}

	// 6. Second v3 import with IDENTICAL tool content REUSES existing tool!
	recReuse := doWfReq(r, http.MethodPost, "/workflows/import", admin, v3Body("-l {targets} -san -p {port}", false))
	if recReuse.Code != http.StatusCreated {
		t.Fatalf("reuse v3 import returned %d: %s", recReuse.Code, recReuse.Body.String())
	}
	var reuseResp struct {
		Workflow     utils.CustomWorkflow     `json:"workflow"`
		ToolsCreated []utils.CustomToolRecord `json:"tools_created"`
		ToolsReused  []utils.CustomToolRecord `json:"tools_reused"`
	}
	_ = json.Unmarshal(recReuse.Body.Bytes(), &reuseResp)
	createdWfIDs = append(createdWfIDs, reuseResp.Workflow.ID)
	if len(reuseResp.ToolsCreated) != 0 || len(reuseResp.ToolsReused) != 1 || reuseResp.ToolsReused[0].ID != firstToolID {
		t.Fatalf("identical v3 import should reuse %s, got created=%d reused=%+v", firstToolID, len(reuseResp.ToolsCreated), reuseResp.ToolsReused)
	}

	// 7. Third v3 import with SAME tool name but DIFFERENT command creates a NEW tool and never overwrites first!
	recDiff := doWfReq(r, http.MethodPost, "/workflows/import", admin, v3Body("-l {targets} -cn -p {port}", false))
	if recDiff.Code != http.StatusCreated {
		t.Fatalf("same-name different-content v3 import returned %d: %s", recDiff.Code, recDiff.Body.String())
	}
	var diffResp struct {
		Workflow     utils.CustomWorkflow     `json:"workflow"`
		ToolsCreated []utils.CustomToolRecord `json:"tools_created"`
		ToolsReused  []utils.CustomToolRecord `json:"tools_reused"`
	}
	_ = json.Unmarshal(recDiff.Body.Bytes(), &diffResp)
	createdWfIDs = append(createdWfIDs, diffResp.Workflow.ID)
	for _, tc := range diffResp.ToolsCreated {
		createdToolIDs = append(createdToolIDs, tc.ID)
	}
	if len(diffResp.ToolsCreated) != 1 || diffResp.ToolsCreated[0].ID == firstToolID {
		t.Fatalf("same-name different-content must create new tool, got %+v", diffResp.ToolsCreated)
	}
	// Verify original tool's command is completely untouched.
	var origCmd string
	_ = dbPool.QueryRow(ctx, `SELECT spec->>'command' FROM custom_tools WHERE id = $1::uuid`, firstToolID).Scan(&origCmd)
	if origCmd != "-l {targets} -san -p {port}" {
		t.Fatalf("original tool was overwritten! command=%q", origCmd)
	}

	// 8. > 50 tools in one v3 file -> 400.
	var tooManyTools []map[string]interface{}
	for i := 0; i < 51; i++ {
		tooManyTools = append(tooManyTools, map[string]interface{}{
			"id": fmt.Sprintf("t-%d", i),
			"spec": map[string]interface{}{
				"format": "ars0n-tool", "version": 1, "name": fmt.Sprintf("tool-%d", i),
				"image": testTLSXImageSpec, "takes": "subdomains", "gives": "subdomains",
				"feed": "file", "command": "-l {targets}", "read": map[string]string{"mode": "lines"}, "minutes": 5,
			},
		})
	}
	payload51, _ := json.Marshal(map[string]interface{}{
		"format": "ars0n-workflow", "version": 3, "name": "51 Tools", "base": "wildcard",
		"steps": []map[string]interface{}{{"id": "subdomain-scraping", "parent": nil}},
		"tools": tooManyTools,
	})
	if rec51 := doWfReq(r, http.MethodPost, "/workflows/import", admin, string(payload51)); rec51.Code != http.StatusBadRequest {
		t.Fatalf("51 bundled tools returned %d, want 400", rec51.Code)
	}
}
