package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"ars0n-framework-v2-server/utils"

	"github.com/google/uuid"
)

func doWfReq(r http.Handler, method, path string, user *utils.AuthUser, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, bytes.NewBufferString(body))
	req.Header.Set("Content-Type", "application/json")
	if user != nil {
		req.Header.Set("X-CSRF-Token", user.CSRFToken)
		req = req.WithContext(utils.WithAuthUser(req.Context(), user))
	}
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	return rec
}

func TestNestedCustomWorkflowsCycleOverThreeWorkflows(t *testing.T) {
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
	if _, err := dbPool.Exec(ctx, `INSERT INTO users (id, email, display_name, role) VALUES ($1, $2, 'Cycle Tester', 'member')`,
		userID, "cyc-"+userID[:8]+"@test.local"); err != nil {
		t.Fatalf("insert user: %v", err)
	}
	user := &utils.AuthUser{ID: userID, Email: "cyc@test.local", Role: "member", AuthMethod: "session", CSRFToken: "tok"}

	create := func(name, stepsJSON string) string {
		rec := doWfReq(r, http.MethodPost, "/workflows", user, fmt.Sprintf(`{"name":%q,"base":"url","steps":%s}`, name, stepsJSON))
		if rec.Code != http.StatusCreated {
			t.Fatalf("create %s returned %d: %s", name, rec.Code, rec.Body.String())
		}
		var wf utils.CustomWorkflow
		if err := json.Unmarshal(rec.Body.Bytes(), &wf); err != nil {
			t.Fatalf("decode %s: %v", name, err)
		}
		wfIDs = append(wfIDs, wf.ID)
		return wf.ID
	}

	cID := create("WF C", `[{"id":"starting-point","parent":null}]`)
	bID := create("WF B", fmt.Sprintf(`[{"id":"nest-c","kind":"workflow","parent":null,"workflow_id":%q}]`, cID))
	aID := create("WF A", fmt.Sprintf(`[{"id":"nest-b","kind":"workflow","parent":null,"workflow_id":%q}]`, bID))

	// Direct self-loop must be refused.
	recSelf := doWfReq(r, http.MethodPut, "/workflows/"+cID, user,
		fmt.Sprintf(`{"name":"WF C","base":"url","steps":[{"id":"self","kind":"workflow","parent":null,"workflow_id":%q}]}`, cID))
	if recSelf.Code != http.StatusBadRequest {
		t.Fatalf("self-loop PUT returned %d, want 400 (body=%s)", recSelf.Code, recSelf.Body.String())
	}

	// 3-workflow cycle C -> A -> B -> C must be refused.
	rec3 := doWfReq(r, http.MethodPut, "/workflows/"+cID, user,
		fmt.Sprintf(`{"name":"WF C","base":"url","steps":[{"id":"nest-a","kind":"workflow","parent":null,"workflow_id":%q}]}`, aID))
	if rec3.Code != http.StatusBadRequest {
		t.Fatalf("3-workflow cycle PUT returned %d, want 400 (body=%s)", rec3.Code, rec3.Body.String())
	}
	if !strings.Contains(strings.ToLower(rec3.Body.String()), "cycle") && !strings.Contains(strings.ToLower(rec3.Body.String()), "contain itself") {
		t.Fatalf("expected cycle error message, got %q", rec3.Body.String())
	}
}

func TestNestedCustomWorkflowsSixthLevelThroughAncestorRefusedWithParentName(t *testing.T) {
	ctx := openToolScanTestDB(t)
	r := buildRouter()

	userID := uuid.New().String()
	var wfIDs []string
	var targetIDs []string
	t.Cleanup(func() {
		if len(targetIDs) > 0 {
			_, _ = dbPool.Exec(ctx, `DELETE FROM scope_targets WHERE id = ANY($1::uuid[])`, targetIDs)
		}
		if len(wfIDs) > 0 {
			_, _ = dbPool.Exec(ctx, `DELETE FROM custom_workflows WHERE id = ANY($1::uuid[])`, wfIDs)
		}
		_, _ = dbPool.Exec(ctx, `DELETE FROM users WHERE id = $1`, userID)
	})
	if _, err := dbPool.Exec(ctx, `INSERT INTO users (id, email, display_name, role) VALUES ($1, $2, 'Depth Tester', 'member')`,
		userID, "depth-"+userID[:8]+"@test.local"); err != nil {
		t.Fatalf("insert user: %v", err)
	}
	user := &utils.AuthUser{ID: userID, Email: "depth@test.local", Role: "member", AuthMethod: "session", CSRFToken: "tok"}

	create := func(name, base, stepsJSON string) string {
		rec := doWfReq(r, http.MethodPost, "/workflows", user, fmt.Sprintf(`{"name":%q,"base":%q,"steps":%s}`, name, base, stepsJSON))
		if rec.Code != http.StatusCreated {
			t.Fatalf("create %s returned %d: %s", name, rec.Code, rec.Body.String())
		}
		var wf utils.CustomWorkflow
		_ = json.Unmarshal(rec.Body.Bytes(), &wf)
		wfIDs = append(wfIDs, wf.ID)
		return wf.ID
	}

	// Build a valid 5-level chain:
	// Level 1: Company "Big company run" -> Level 2: Wildcard "WC" -> Level 3: URL "U1" -> Level 4: URL "U2" -> Level 5: URL "U3"
	u4ID := create("Token leaf", "url", `[{"id":"starting-point","parent":null}]`)
	u3ID := create("Token checks", "url", `[{"id":"authentication","parent":null}]`)
	u2ID := create("Auth deep dive", "url", fmt.Sprintf(`[{"id":"tok","kind":"workflow","parent":null,"workflow_id":%q}]`, u3ID))
	u1ID := create("Northwind URL", "url", fmt.Sprintf(`[{"id":"auth","kind":"workflow","parent":null,"workflow_id":%q}]`, u2ID))
	wcID := create("Northwind Wildcard", "wildcard", fmt.Sprintf(`[{"id":"url-workflow","parent":null,"workflow_id":%q}]`, u1ID))
	_ = create("Big company run", "company", fmt.Sprintf(`[{"id":"wildcard-workflow","parent":null,"workflow_id":%q}]`, wcID))

	// Editing level-5 workflow "Token checks" (u3) to include "Token leaf" (u4) makes "Big company run" 6 levels deep.
	rec := doWfReq(r, http.MethodPut, "/workflows/"+u3ID, user,
		fmt.Sprintf(`{"name":"Token checks","base":"url","steps":[{"id":"leaf","kind":"workflow","parent":null,"workflow_id":%q}]}`, u4ID))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("6th level via ancestor returned %d, want 400 (body=%s)", rec.Code, rec.Body.String())
	}
	want := "Big company run would be 6 levels deep. The limit is 5."
	if !strings.Contains(rec.Body.String(), want) {
		t.Fatalf("expected error containing %q, got %q", want, rec.Body.String())
	}

	// Also test target assignment & child creation depth check (Company -> Wildcard -> URL child).
	// Create a 4-level standalone URL workflow (valid on a top-level URL target, invalid on a Company->Wildcard->URL child!).
	deep4ID := create("Four level URL", "url", fmt.Sprintf(`[{"id":"u1","kind":"workflow","parent":null,"workflow_id":%q}]`, u1ID))

	cmpID := uuid.New().String()
	wTargetID := uuid.New().String()
	uTargetID := uuid.New().String()
	targetIDs = append(targetIDs, cmpID, wTargetID, uTargetID)
	if _, err := dbPool.Exec(ctx, `INSERT INTO scope_targets (id, type, mode, scope_target, active, visibility, created_by, parent_id) VALUES
		($1, 'Company', 'Passive', 'Northwind Group', false, 'workspace', $4, NULL),
		($2, 'Wildcard', 'Passive', '*.northwind.example', false, 'workspace', $4, $1),
		($3, 'URL', 'Passive', 'https://app.northwind.example', false, 'workspace', $4, $2)`,
		cmpID, wTargetID, uTargetID, userID); err != nil {
		t.Fatalf("insert target hierarchy: %v", err)
	}

	// Assigning 3-level u1ID to URL child under Company->Wildcard = 2 + 3 = 5 -> allowed!
	recOK := doWfReq(r, http.MethodPut, "/scopetarget/"+uTargetID+"/workflow", user, fmt.Sprintf(`{"workflow_id":%q}`, u1ID))
	if recOK.Code != http.StatusOK {
		t.Fatalf("assign 3-level URL wf at depth 3 returned %d: %s", recOK.Code, recOK.Body.String())
	}
	// Assigning 4-level deep4ID to URL child under Company->Wildcard = 2 + 4 = 6 -> refused!
	recTooDeep := doWfReq(r, http.MethodPut, "/scopetarget/"+uTargetID+"/workflow", user, fmt.Sprintf(`{"workflow_id":%q}`, deep4ID))
	if recTooDeep.Code != http.StatusBadRequest {
		t.Fatalf("assign 4-level URL wf at depth 3 returned %d, want 400 (body=%s)", recTooDeep.Code, recTooDeep.Body.String())
	}
	if !strings.Contains(recTooDeep.Body.String(), "Northwind Group would be 6 levels deep. The limit is 5.") {
		t.Fatalf("unexpected target depth error: %q", recTooDeep.Body.String())
	}

	// Creating a new URL child under wTargetID with 4-level deep4ID -> refused!
	recChildDeep := doWfReq(r, http.MethodPost, "/scopetarget/"+wTargetID+"/children", user,
		fmt.Sprintf(`{"type":"URL","values":["https://deep.northwind.example"],"workflow_id":%q}`, deep4ID))
	if recChildDeep.Code != http.StatusBadRequest {
		t.Fatalf("POST /children with 4-level URL wf at depth 3 returned %d, want 400 (body=%s)", recChildDeep.Code, recChildDeep.Body.String())
	}
}

func TestNestedCustomWorkflowsConcurrentSavesPreventCycle(t *testing.T) {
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
	if _, err := dbPool.Exec(ctx, `INSERT INTO users (id, email, display_name, role) VALUES ($1, $2, 'Race Tester', 'member')`,
		userID, "race-"+userID[:8]+"@test.local"); err != nil {
		t.Fatalf("insert user: %v", err)
	}
	user := &utils.AuthUser{ID: userID, Email: "race@test.local", Role: "member", AuthMethod: "session", CSRFToken: "tok"}

	recA := doWfReq(r, http.MethodPost, "/workflows", user, `{"name":"Race A","base":"url","steps":[{"id":"starting-point","parent":null}]}`)
	recB := doWfReq(r, http.MethodPost, "/workflows", user, `{"name":"Race B","base":"url","steps":[{"id":"authentication","parent":null}]}`)
	var wfA, wfB utils.CustomWorkflow
	_ = json.Unmarshal(recA.Body.Bytes(), &wfA)
	_ = json.Unmarshal(recB.Body.Bytes(), &wfB)
	wfIDs = append(wfIDs, wfA.ID, wfB.ID)

	startCh := make(chan struct{})
	var wg sync.WaitGroup
	codes := make([]int, 2)

	wg.Add(2)
	go func() {
		defer wg.Done()
		<-startCh
		rec := doWfReq(r, http.MethodPut, "/workflows/"+wfA.ID, user,
			fmt.Sprintf(`{"name":"Race A","base":"url","steps":[{"id":"ref-b","kind":"workflow","parent":null,"workflow_id":%q}]}`, wfB.ID))
		codes[0] = rec.Code
	}()
	go func() {
		defer wg.Done()
		<-startCh
		rec := doWfReq(r, http.MethodPut, "/workflows/"+wfB.ID, user,
			fmt.Sprintf(`{"name":"Race B","base":"url","steps":[{"id":"ref-a","kind":"workflow","parent":null,"workflow_id":%q}]}`, wfA.ID))
		codes[1] = rec.Code
	}()

	close(startCh)
	wg.Wait()

	okCount := 0
	badCount := 0
	for _, c := range codes {
		if c == http.StatusOK {
			okCount++
		} else if c == http.StatusBadRequest {
			badCount++
		}
	}
	if okCount != 1 || badCount != 1 {
		t.Fatalf("expected exactly one 200 and one 400 under concurrent opposite saves, got codes=%v", codes)
	}
}

func TestNestedCustomWorkflowsDeleteInUseReturns409WithParentNames(t *testing.T) {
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
	if _, err := dbPool.Exec(ctx, `INSERT INTO users (id, email, display_name, role) VALUES ($1, $2, 'Del Tester', 'member')`,
		userID, "del-"+userID[:8]+"@test.local"); err != nil {
		t.Fatalf("insert user: %v", err)
	}
	user := &utils.AuthUser{ID: userID, Email: "del@test.local", Role: "member", AuthMethod: "session", CSRFToken: "tok"}

	recChild := doWfReq(r, http.MethodPost, "/workflows", user, `{"name":"Token checks","base":"url","steps":[{"id":"authentication","parent":null}]}`)
	var childWf utils.CustomWorkflow
	_ = json.Unmarshal(recChild.Body.Bytes(), &childWf)
	wfIDs = append(wfIDs, childWf.ID)

	recP1 := doWfReq(r, http.MethodPost, "/workflows", user,
		fmt.Sprintf(`{"name":"Alpha run","base":"url","steps":[{"id":"tc","kind":"workflow","parent":null,"workflow_id":%q}]}`, childWf.ID))
	recP2 := doWfReq(r, http.MethodPost, "/workflows", user,
		fmt.Sprintf(`{"name":"Beta run","base":"url","steps":[{"id":"tc","kind":"workflow","parent":null,"workflow_id":%q}]}`, childWf.ID))
	var p1, p2 utils.CustomWorkflow
	_ = json.Unmarshal(recP1.Body.Bytes(), &p1)
	_ = json.Unmarshal(recP2.Body.Bytes(), &p2)
	wfIDs = append(wfIDs, p1.ID, p2.ID)

	// Deleting Token checks while referenced must return 409 naming both parents.
	recDel := doWfReq(r, http.MethodDelete, "/workflows/"+childWf.ID, user, "")
	if recDel.Code != http.StatusConflict {
		t.Fatalf("DELETE in-use workflow returned %d, want 409 (body=%s)", recDel.Code, recDel.Body.String())
	}
	var errResp struct {
		Error   string   `json:"error"`
		Message string   `json:"message"`
		Parents []string `json:"parents"`
	}
	if err := json.Unmarshal(recDel.Body.Bytes(), &errResp); err != nil {
		t.Fatalf("decode 409 body: %v", err)
	}
	if len(errResp.Parents) != 2 || errResp.Parents[0] != "Alpha run" || errResp.Parents[1] != "Beta run" {
		t.Fatalf("expected parents=[Alpha run, Beta run], got %+v", errResp.Parents)
	}

	// Remove references from both parents, then deletion succeeds.
	doWfReq(r, http.MethodPut, "/workflows/"+p1.ID, user, `{"name":"Alpha run","base":"url","steps":[{"id":"starting-point","parent":null}]}`)
	doWfReq(r, http.MethodPut, "/workflows/"+p2.ID, user, `{"name":"Beta run","base":"url","steps":[{"id":"starting-point","parent":null}]}`)
	recDel2 := doWfReq(r, http.MethodDelete, "/workflows/"+childWf.ID, user, "")
	if recDel2.Code != http.StatusOK {
		t.Fatalf("DELETE unreferenced workflow returned %d: %s", recDel2.Code, recDel2.Body.String())
	}
}

func TestNestedCustomWorkflowsImportV1V2BrokenAndTooLarge(t *testing.T) {
	ctx := openToolScanTestDB(t)
	r := buildRouter()

	ownerID := uuid.New().String()
	importerID := uuid.New().String()
	var createdIDs []string
	t.Cleanup(func() {
		if len(createdIDs) > 0 {
			_, _ = dbPool.Exec(ctx, `DELETE FROM custom_workflows WHERE id = ANY($1::uuid[])`, createdIDs)
		}
		_, _ = dbPool.Exec(ctx, `DELETE FROM users WHERE id = ANY($1::uuid[])`, []string{ownerID, importerID})
	})
	for _, u := range []struct{ id, email, name string }{
		{ownerID, "imp-owner-" + ownerID[:8] + "@test.local", "Owner"},
		{importerID, "imp-user-" + importerID[:8] + "@test.local", "Importer"},
	} {
		if _, err := dbPool.Exec(ctx, `INSERT INTO users (id, email, display_name, role) VALUES ($1, $2, $3, 'member')`, u.id, u.email, u.name); err != nil {
			t.Fatalf("insert user: %v", err)
		}
	}
	importer := &utils.AuthUser{ID: importerID, Email: "importer@test.local", Role: "member", AuthMethod: "session", CSRFToken: "tok"}

	// 1. Broken JSON -> 400
	if rec := doWfReq(r, http.MethodPost, "/workflows/import", importer, `{not valid json`); rec.Code != http.StatusBadRequest {
		t.Fatalf("broken JSON returned %d, want 400", rec.Code)
	}

	// 2. > 256 KB -> 413
	huge := `{"format":"ars0n-workflow","version":2,"name":"Huge","base":"url","steps":[{"id":"m1","kind":"manual","parent":null,"title":"Huge","note":"` + strings.Repeat("a", 260*1024) + `"}]}`
	if rec := doWfReq(r, http.MethodPost, "/workflows/import", importer, huge); rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf(">256KB import returned %d, want 413", rec.Code)
	}

	// 3. > 20 workflows -> 400
	subList := make([]string, 20)
	for i := range subList {
		subList[i] = fmt.Sprintf(`{"id":"sub-%d","name":"Sub %d","base":"url","steps":[{"id":"starting-point","parent":null}]}`, i, i)
	}
	tooMany := fmt.Sprintf(`{"format":"ars0n-workflow","version":2,"name":"Root","base":"url","steps":[],"workflows":[%s]}`, strings.Join(subList, ","))
	if rec := doWfReq(r, http.MethodPost, "/workflows/import", importer, tooMany); rec.Code != http.StatusBadRequest {
		t.Fatalf(">20 workflows returned %d, want 400 (body=%s)", rec.Code, rec.Body.String())
	}

	// 4. Version 1 import still works, drops unknown step, resets missing child workflow, owns result.
	v1 := `{
		"format": "ars0n-workflow",
		"version": 1,
		"name": "Legacy wildcard",
		"base": "wildcard",
		"steps": [
			{"id": "subdomain-scraping", "parent": null, "off_tools": ["gau"]},
			{"id": "unknown-future-step", "parent": null},
			{"id": "url-workflow", "parent": null, "workflow_id": "11111111-1111-4111-8111-111111111119"}
		]
	}`
	recV1 := doWfReq(r, http.MethodPost, "/workflows/import", importer, v1)
	if recV1.Code != http.StatusCreated {
		t.Fatalf("v1 import returned %d: %s", recV1.Code, recV1.Body.String())
	}
	var v1Resp struct {
		Workflow      utils.CustomWorkflow `json:"workflow"`
		DroppedIDs    []string             `json:"dropped_ids"`
		ResetChildIDs []string             `json:"reset_child_ids"`
	}
	if err := json.Unmarshal(recV1.Body.Bytes(), &v1Resp); err != nil {
		t.Fatalf("decode v1 response: %v", err)
	}
	createdIDs = append(createdIDs, v1Resp.Workflow.ID)
	if v1Resp.Workflow.CreatedBy != importerID {
		t.Fatalf("v1 created_by = %q, want %q", v1Resp.Workflow.CreatedBy, importerID)
	}
	if len(v1Resp.DroppedIDs) != 1 || v1Resp.DroppedIDs[0] != "unknown-future-step" {
		t.Fatalf("v1 dropped_ids = %v, want [unknown-future-step]", v1Resp.DroppedIDs)
	}
	if len(v1Resp.ResetChildIDs) != 1 || v1Resp.ResetChildIDs[0] != "url-workflow" {
		t.Fatalf("v1 reset_child_ids = %v, want [url-workflow]", v1Resp.ResetChildIDs)
	}

	// 5. Version 2 import carries nested workflows + manual step, allocates brand-new UUIDs, remaps refs, never overwrites.
	origChildID := uuid.New().String()
	v2 := fmt.Sprintf(`{
		"format": "ars0n-workflow",
		"version": 2,
		"name": "Northwind URL pack",
		"base": "url",
		"steps": [
			{"id": "starting-point", "parent": null},
			{"id": "nested-tokens", "kind": "workflow", "parent": null, "title": "Token checks", "workflow_id": %q}
		],
		"workflows": [
			{
				"id": %q,
				"name": "Token checks",
				"base": "url",
				"steps": [
					{"id": "authentication", "parent": null},
					{"id": "check-alg-none", "kind": "manual", "parent": null, "title": "Check alg none", "note": "Decode the token header and test alg:none."}
				]
			}
		]
	}`, origChildID, origChildID)

	recV2 := doWfReq(r, http.MethodPost, "/workflows/import", importer, v2)
	if recV2.Code != http.StatusCreated {
		t.Fatalf("v2 import returned %d: %s", recV2.Code, recV2.Body.String())
	}
	var v2Resp struct {
		Workflow  utils.CustomWorkflow   `json:"workflow"`
		Workflows []utils.CustomWorkflow `json:"workflows"`
	}
	if err := json.Unmarshal(recV2.Body.Bytes(), &v2Resp); err != nil {
		t.Fatalf("decode v2 response: %v", err)
	}
	if len(v2Resp.Workflows) != 2 {
		t.Fatalf("v2 expected 2 created workflows, got %d", len(v2Resp.Workflows))
	}
	for _, w := range v2Resp.Workflows {
		createdIDs = append(createdIDs, w.ID)
		if w.CreatedBy != importerID {
			t.Fatalf("v2 workflow %s created_by = %q, want %q", w.Name, w.CreatedBy, importerID)
		}
		if w.ID == origChildID {
			t.Fatalf("v2 import reused original UUID %s instead of creating a new one", origChildID)
		}
	}
	// Verify root step points to the newly created child UUID.
	remappedRef := v2Resp.Workflow.Steps[1].WorkflowID
	if remappedRef == nil || *remappedRef != v2Resp.Workflows[1].ID {
		t.Fatalf("v2 root step workflow_id = %v, want remapped child %s", remappedRef, v2Resp.Workflows[1].ID)
	}
}

func TestNestedCustomWorkflowsProgressManualAndOverLessons(t *testing.T) {
	ctx := openToolScanTestDB(t)
	r := buildRouter()

	userID := uuid.New().String()
	urlID := uuid.New().String()
	var wfIDs []string
	t.Cleanup(func() {
		_, _ = dbPool.Exec(ctx, `DELETE FROM scope_targets WHERE id = $1`, urlID)
		if len(wfIDs) > 0 {
			_, _ = dbPool.Exec(ctx, `DELETE FROM custom_workflows WHERE id = ANY($1::uuid[])`, wfIDs)
		}
		_, _ = dbPool.Exec(ctx, `DELETE FROM users WHERE id = $1`, userID)
	})
	if _, err := dbPool.Exec(ctx, `INSERT INTO users (id, email, display_name, role) VALUES ($1, $2, 'Prog Nested', 'member')`,
		userID, "pn-"+userID[:8]+"@test.local"); err != nil {
		t.Fatalf("insert user: %v", err)
	}
	user := &utils.AuthUser{ID: userID, Email: "pn@test.local", Role: "member", AuthMethod: "session", CSRFToken: "tok"}

	if _, err := dbPool.Exec(ctx, `INSERT INTO scope_targets (id, type, mode, scope_target, active, visibility, created_by) VALUES
		($1, 'URL', 'Passive', 'https://app.northwind.example', false, 'workspace', $2)`, urlID, userID); err != nil {
		t.Fatalf("insert url target: %v", err)
	}

	// Shared small workflow "Token checks": 1 built-in lesson (authentication) + 1 manual lesson (jwt-check).
	recInner := doWfReq(r, http.MethodPost, "/workflows", user, `{
		"name": "Token checks",
		"base": "url",
		"steps": [
			{"id": "authentication", "parent": null},
			{"id": "jwt-check", "kind": "manual", "parent": null, "title": "Check JWT signing", "note": "Verify RS256 vs HS256."}
		]
	}`)
	var innerWf utils.CustomWorkflow
	_ = json.Unmarshal(recInner.Body.Bytes(), &innerWf)
	wfIDs = append(wfIDs, innerWf.ID)

	// Outer workflow "Northwind URL": 1 manual lesson (review-headers) + 1 nested workflow (Token checks).
	recOuter := doWfReq(r, http.MethodPost, "/workflows", user, fmt.Sprintf(`{
		"name": "Northwind URL",
		"base": "url",
		"steps": [
			{"id": "review-headers", "kind": "manual", "parent": null, "title": "Review headers", "note": "Inspect CSP and HSTS."},
			{"id": "token-step", "kind": "workflow", "parent": null, "title": "Token checks", "workflow_id": %q}
		]
	}`, innerWf.ID))
	var outerWf utils.CustomWorkflow
	_ = json.Unmarshal(recOuter.Body.Bytes(), &outerWf)
	wfIDs = append(wfIDs, outerWf.ID)

	// Assign outerWf to urlID.
	if rec := doWfReq(r, http.MethodPut, "/scopetarget/"+urlID+"/workflow", user, fmt.Sprintf(`{"workflow_id":%q}`, outerWf.ID)); rec.Code != http.StatusOK {
		t.Fatalf("assign outer workflow: %d %s", rec.Code, rec.Body.String())
	}

	// Initial progress: 0%, 2 lessons (review-headers + nested token-step over:"lessons").
	code, p0, body := getProgressHTTP(t, r, urlID, user)
	if code != http.StatusOK {
		t.Fatalf("GET /progress: %d %s", code, body)
	}
	if p0.Percent != 0 || p0.LessonsTotal != 2 {
		t.Fatalf("initial nested progress: pct=%d total=%d, want 0 and 2", p0.Percent, p0.LessonsTotal)
	}
	tokLesson := findLesson(t, p0, "token-step")
	if tokLesson.Nested == nil || tokLesson.Nested.Over != "lessons" || len(tokLesson.Nested.Lessons) != 2 {
		t.Fatalf("expected nested over=lessons with 2 sub-lessons, got %+v", tokLesson.Nested)
	}

	// Marking nested workflow step itself as "done" must be refused (400).
	codeBad, _, _ := putProgressMarkHTTP(t, r, urlID, user, "custom/"+outerWf.ID+"/token-step", "", "done")
	if codeBad != http.StatusBadRequest {
		t.Fatalf("marking nested workflow done returned %d, want 400", codeBad)
	}

	// Mark manual step inside Token checks ("custom/<inner>/jwt-check") as done ->
	// Token checks becomes 50% (1 of 2), Outer becomes 25% (avg of 0 and 50).
	code, p1, body := putProgressMarkHTTP(t, r, urlID, user, "custom/"+innerWf.ID+"/jwt-check", "", "done")
	if code != http.StatusOK {
		t.Fatalf("PUT custom manual mark returned %d: %s", code, body)
	}
	tok1 := findLesson(t, p1, "token-step")
	if tok1.Percent != 50 || tok1.Nested.Finished != 1 || p1.Percent != 25 {
		t.Fatalf("after inner manual mark: inner=%d%% finished=%d outer=%d%%, want 50%%, 1, 25%%",
			tok1.Percent, tok1.Nested.Finished, p1.Percent)
	}

	// Mark built-in authentication inside Token checks as done -> Token checks hits 100%, Outer hits 50%.
	code, p2, body := putProgressMarkHTTP(t, r, urlID, user, "url/authentication/authentication", "", "done")
	if code != http.StatusOK {
		t.Fatalf("PUT built-in auth mark returned %d: %s", code, body)
	}
	tok2 := findLesson(t, p2, "token-step")
	if tok2.State != "done" || tok2.Percent != 100 || p2.Percent != 50 || p2.LessonsDone != 1 {
		t.Fatalf("after inner built-in done: inner=%s/%d%% outer=%d%% done=%d",
			tok2.State, tok2.Percent, p2.Percent, p2.LessonsDone)
	}

	// Mark outer manual step done -> Outer hits 100%!
	code, p3, body := putProgressMarkHTTP(t, r, urlID, user, "custom/"+outerWf.ID+"/review-headers", "", "done")
	if code != http.StatusOK {
		t.Fatalf("PUT outer manual mark returned %d: %s", code, body)
	}
	if p3.Percent != 100 || p3.LessonsDone != 2 {
		t.Fatalf("after outer manual done: pct=%d done=%d, want 100 and 2", p3.Percent, p3.LessonsDone)
	}
}

// Five levels of 100 steps that all name the next workflow fit in a 23 KB file and unfold to 10^10
// lessons. Reading the progress of a target with such a workflow used up all memory.
func TestNestedCustomWorkflowsThatUnfoldWithoutEndAreRefusedAndNeverWalked(t *testing.T) {
	ctx := openToolScanTestDB(t)
	r := buildRouter()

	userID, urlID := uuid.New().String(), uuid.New().String()
	const levels = 5
	ids := make([]string, levels)
	for i := range ids {
		ids[i] = uuid.New().String()
	}
	t.Cleanup(func() {
		_, _ = dbPool.Exec(ctx, `DELETE FROM scope_targets WHERE id = $1`, urlID)
		_, _ = dbPool.Exec(ctx, `DELETE FROM custom_workflows WHERE id = ANY($1::uuid[]) OR created_by = $2`, ids, userID)
		_, _ = dbPool.Exec(ctx, `DELETE FROM users WHERE id = $1`, userID)
	})
	if _, err := dbPool.Exec(ctx, `INSERT INTO users (id, email, display_name, role) VALUES ($1, $2, 'Unfold Tester', 'member')`,
		userID, "unf-"+userID[:8]+"@test.local"); err != nil {
		t.Fatalf("insert user: %v", err)
	}
	user := &utils.AuthUser{ID: userID, Email: "unf@test.local", Role: "member", AuthMethod: "session", CSRFToken: "tok"}

	stepsFor := func(level, count int, next string) string {
		if level == levels-1 {
			return `[{"id":"starting-point","parent":null}]`
		}
		steps := make([]string, count)
		for i := range steps {
			steps[i] = fmt.Sprintf(`{"id":"s%d","kind":"workflow","parent":null,"workflow_id":%q}`, i, next)
		}
		return "[" + strings.Join(steps, ",") + "]"
	}

	importFile := func(count int) *httptest.ResponseRecorder {
		var inside []string
		for l := 1; l < levels; l++ {
			inside = append(inside, fmt.Sprintf(`{"id":"w%d","name":"Level %d","base":"url","steps":%s}`, l, l, stepsFor(l, count, fmt.Sprintf("w%d", l+1))))
		}
		return doWfReq(r, http.MethodPost, "/workflows/import", user, fmt.Sprintf(
			`{"format":"ars0n-workflow","version":2,"id":"w0","name":"Level 0","base":"url","steps":%s,"workflows":[%s]}`,
			stepsFor(0, count, "w1"), strings.Join(inside, ",")))
	}
	if rec := importFile(100); rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "more than 500 lessons") {
		t.Fatalf("import returned %d %s, want 400 with the lesson limit", rec.Code, rec.Body.String())
	}
	if rec := importFile(3); rec.Code != http.StatusCreated {
		t.Fatalf("a small file with the same shape returned %d %s, want 201", rec.Code, rec.Body.String())
	}

	// An imported database skips the check above, so the reader has to stop by itself.
	for l := levels - 1; l >= 0; l-- {
		next := ""
		if l < levels-1 {
			next = ids[l+1]
		}
		if _, err := dbPool.Exec(ctx, `INSERT INTO custom_workflows (id, name, base, steps, created_by) VALUES ($1, $2, 'url', $3::jsonb, $4)`,
			ids[l], fmt.Sprintf("Stored %d", l), stepsFor(l, 100, next), userID); err != nil {
			t.Fatalf("insert level %d: %v", l, err)
		}
	}
	if _, err := dbPool.Exec(ctx, `INSERT INTO scope_targets (id, type, mode, scope_target, active, visibility, created_by, workflow_id) VALUES
		($1, 'URL', 'Passive', 'https://unfold.northwind.example', false, 'workspace', $2, $3)`, urlID, userID, ids[0]); err != nil {
		t.Fatalf("insert target: %v", err)
	}
	code, p, body := getProgressHTTP(t, r, urlID, user)
	if code != http.StatusOK || p.LessonsTotal != 100 {
		t.Fatalf("GET /progress: %d, %d lessons, want 200 and 100", code, p.LessonsTotal)
	}
	if len(body) > 1<<20 {
		t.Fatalf("the answer has %d bytes, want it cut off well below 1 MB", len(body))
	}
}
