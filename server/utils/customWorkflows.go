package utils

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/gorilla/mux"
	"github.com/jackc/pgx/v5"
)

const maxCustomWorkflowBodyBytes = 64 * 1024

var (
	workflowSlugRe     = regexp.MustCompile(`^[a-z][a-z0-9-]{0,63}$`)
	workflowToolSlugRe = regexp.MustCompile(`^[a-z0-9_-]{1,64}$`)
)

// CustomWorkflowStep is one entry in custom_workflows.steps JSONB.
type CustomWorkflowStep struct {
	ID         string   `json:"id"`
	Parent     *string  `json:"parent"`
	Title      string   `json:"title,omitempty"`
	OffTools   []string `json:"off_tools,omitempty"`
	WorkflowID *string  `json:"workflow_id,omitempty"`
}

// CustomWorkflow is the API wire representation of a saved custom workflow.
type CustomWorkflow struct {
	ID         string               `json:"id"`
	Name       string               `json:"name"`
	Base       string               `json:"base"`
	Steps      []CustomWorkflowStep `json:"steps"`
	CreatedBy  string               `json:"created_by,omitempty"`
	CreatedAt  time.Time            `json:"created_at"`
	UpdatedAt  time.Time            `json:"updated_at"`
	UsageCount int                  `json:"usage_count"`
	CanEdit    bool                 `json:"can_edit"`
}

type customWorkflowUpsertReq struct {
	Name  string               `json:"name"`
	Base  string               `json:"base"`
	Steps []CustomWorkflowStep `json:"steps"`
}

func validateCustomWorkflowPayload(req *customWorkflowUpsertReq) (string, string, []CustomWorkflowStep, string) {
	name := strings.TrimSpace(req.Name)
	if len([]rune(name)) < 1 || len([]rune(name)) > 60 {
		return "", "", nil, "Workflow name must be between 1 and 60 characters"
	}

	base := strings.ToLower(strings.TrimSpace(req.Base))
	if base != "company" && base != "wildcard" && base != "url" {
		return "", "", nil, "Workflow base must be company, wildcard, or url"
	}

	if req.Steps == nil {
		return "", "", nil, "Workflow steps must be a JSON array"
	}
	if len(req.Steps) > 100 {
		return "", "", nil, "Workflow cannot exceed 100 steps"
	}

	seen := make(map[string]int, len(req.Steps)) // id -> depth (1-based)
	cleaned := make([]CustomWorkflowStep, 0, len(req.Steps))

	for _, raw := range req.Steps {
		id := strings.TrimSpace(raw.ID)
		if !workflowSlugRe.MatchString(id) {
			return "", "", nil, "Step id must be a lowercase slug starting with a letter: " + id
		}
		if _, dup := seen[id]; dup {
			return "", "", nil, "Duplicate step id in workflow: " + id
		}

		var parentPtr *string
		depth := 1
		if raw.Parent != nil {
			p := strings.TrimSpace(*raw.Parent)
			if p != "" {
				parentDepth, ok := seen[p]
				if !ok {
					return "", "", nil, "Step " + id + " references parent " + p + " which does not appear earlier"
				}
				depth = parentDepth + 1
				if depth > 3 {
					return "", "", nil, "Step " + id + " exceeds the maximum nesting depth of 3 levels"
				}
				pCopy := p
				parentPtr = &pCopy
			}
		}

		title := strings.TrimSpace(raw.Title)
		if len([]rune(title)) > 36 {
			return "", "", nil, "Step title cannot exceed 36 characters: " + id
		}

		var offTools []string
		if len(raw.OffTools) > 0 {
			seenTools := make(map[string]bool, len(raw.OffTools))
			for _, tk := range raw.OffTools {
				tClean := strings.TrimSpace(tk)
				if tClean == "" {
					continue
				}
				if !workflowToolSlugRe.MatchString(tClean) {
					return "", "", nil, "Invalid tool key in off_tools: " + tClean
				}
				if !seenTools[tClean] {
					seenTools[tClean] = true
					offTools = append(offTools, tClean)
				}
			}
		}

		var wfIDPtr *string
		if raw.WorkflowID != nil {
			w := strings.TrimSpace(*raw.WorkflowID)
			if w != "" {
				if _, err := uuid.Parse(w); err != nil {
					return "", "", nil, "Invalid child workflow_id on step " + id
				}
				wCopy := w
				wfIDPtr = &wCopy
			}
		}

		seen[id] = depth
		cleaned = append(cleaned, CustomWorkflowStep{
			ID:         id,
			Parent:     parentPtr,
			Title:      title,
			OffTools:   offTools,
			WorkflowID: wfIDPtr,
		})
	}

	return name, base, cleaned, ""
}

func decodeLimitedWorkflowBody(w http.ResponseWriter, r *http.Request) (*customWorkflowUpsertReq, int, string) {
	limited := http.MaxBytesReader(w, r.Body, maxCustomWorkflowBodyBytes)
	rawBytes, err := io.ReadAll(limited)
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			return nil, http.StatusRequestEntityTooLarge, "Workflow payload exceeds 64 KB limit"
		}
		return nil, http.StatusBadRequest, "Failed to read request body"
	}
	if len(rawBytes) > maxCustomWorkflowBodyBytes {
		return nil, http.StatusRequestEntityTooLarge, "Workflow payload exceeds 64 KB limit"
	}
	var req customWorkflowUpsertReq
	if err := json.Unmarshal(rawBytes, &req); err != nil {
		return nil, http.StatusBadRequest, "Invalid JSON payload"
	}
	return &req, 0, ""
}

// HandleListCustomWorkflows handles GET /workflows.
func HandleListCustomWorkflows(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	user := AuthUserFromContext(ctx)

	allowedIDs, err := AccessibleScopeTargetIDSet(ctx, user)
	if err != nil {
		WriteError(w, http.StatusInternalServerError, "db_error", "Failed checking target visibility")
		return
	}

	usage := map[string]int{}
	if uRows, uerr := dbPool.Query(ctx, `SELECT id::text, workflow_id::text FROM scope_targets WHERE workflow_id IS NOT NULL`); uerr == nil {
		for uRows.Next() {
			var tid, wfid string
			if uRows.Scan(&tid, &wfid) == nil {
				if allowedIDs == nil || allowedIDs[tid] {
					usage[wfid]++
				}
			}
		}
		uRows.Close()
	}

	rows, err := dbPool.Query(ctx, `
		SELECT id::text, name, base, steps, COALESCE(created_by::text, ''), created_at, updated_at
		  FROM custom_workflows
		 ORDER BY updated_at DESC, name ASC`)
	if err != nil {
		log.Printf("[WORKFLOWS] list failed: %v", err)
		http.Error(w, "Failed to load workflows", http.StatusInternalServerError)
		return
	}
	defer rows.Close()

	list := make([]CustomWorkflow, 0)
	for rows.Next() {
		var wf CustomWorkflow
		var stepsRaw []byte
		if err := rows.Scan(&wf.ID, &wf.Name, &wf.Base, &stepsRaw, &wf.CreatedBy, &wf.CreatedAt, &wf.UpdatedAt); err != nil {
			continue
		}
		wf.Steps = []CustomWorkflowStep{}
		_ = json.Unmarshal(stepsRaw, &wf.Steps)
		wf.UsageCount = usage[wf.ID]
		wf.CanEdit = user == nil || user.IsAdmin() || (wf.CreatedBy != "" && wf.CreatedBy == user.ID)
		list = append(list, wf)
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(list)
}

// HandleCreateCustomWorkflow handles POST /workflows.
func HandleCreateCustomWorkflow(w http.ResponseWriter, r *http.Request) {
	req, status, msg := decodeLimitedWorkflowBody(w, r)
	if status != 0 {
		http.Error(w, msg, status)
		return
	}

	name, base, steps, valErr := validateCustomWorkflowPayload(req)
	if valErr != "" {
		http.Error(w, valErr, http.StatusBadRequest)
		return
	}

	stepsJSON, err := json.Marshal(steps)
	if err != nil {
		http.Error(w, "Failed to encode steps", http.StatusInternalServerError)
		return
	}
	if len(stepsJSON) > maxCustomWorkflowBodyBytes {
		http.Error(w, "Workflow steps exceed 64 KB limit", http.StatusRequestEntityTooLarge)
		return
	}

	user := AuthUserFromContext(r.Context())
	var createdBy interface{}
	if user != nil && user.ID != "" {
		createdBy = user.ID
	}

	var wf CustomWorkflow
	var createdByStr string
	err = dbPool.QueryRow(r.Context(), `
		INSERT INTO custom_workflows (name, base, steps, created_by)
		VALUES ($1, $2, $3::jsonb, $4)
		RETURNING id::text, name, base, COALESCE(created_by::text, ''), created_at, updated_at`,
		name, base, string(stepsJSON), createdBy).
		Scan(&wf.ID, &wf.Name, &wf.Base, &createdByStr, &wf.CreatedAt, &wf.UpdatedAt)
	if err != nil {
		log.Printf("[WORKFLOWS] create failed: %v", err)
		http.Error(w, "Failed to create workflow", http.StatusInternalServerError)
		return
	}
	wf.CreatedBy = createdByStr
	wf.Steps = steps
	wf.CanEdit = true

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	_ = json.NewEncoder(w).Encode(wf)
}

// HandleUpdateCustomWorkflow handles PUT /workflows/{id}.
func HandleUpdateCustomWorkflow(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	id := strings.TrimSpace(mux.Vars(r)["id"])
	if _, err := uuid.Parse(id); err != nil {
		http.Error(w, "Invalid workflow ID", http.StatusBadRequest)
		return
	}

	var existingBase string
	var createdBy sql.NullString
	err := dbPool.QueryRow(ctx, `SELECT base, created_by::text FROM custom_workflows WHERE id = $1`, id).Scan(&existingBase, &createdBy)
	if errors.Is(err, pgx.ErrNoRows) {
		http.Error(w, "Workflow not found", http.StatusNotFound)
		return
	}
	if err != nil {
		http.Error(w, "Failed to load workflow", http.StatusInternalServerError)
		return
	}

	user := AuthUserFromContext(ctx)
	if user != nil && !user.IsAdmin() && (!createdBy.Valid || createdBy.String != user.ID) {
		WriteError(w, http.StatusForbidden, "forbidden", "Only the creator or an admin can edit this workflow")
		return
	}

	req, status, msg := decodeLimitedWorkflowBody(w, r)
	if status != 0 {
		http.Error(w, msg, status)
		return
	}
	if strings.TrimSpace(req.Base) == "" {
		req.Base = existingBase
	}
	name, base, steps, valErr := validateCustomWorkflowPayload(req)
	if valErr != "" {
		http.Error(w, valErr, http.StatusBadRequest)
		return
	}
	if base != existingBase {
		http.Error(w, "Workflow base cannot be changed after creation", http.StatusBadRequest)
		return
	}

	stepsJSON, err := json.Marshal(steps)
	if err != nil {
		http.Error(w, "Failed to encode steps", http.StatusInternalServerError)
		return
	}

	var wf CustomWorkflow
	var cb string
	err = dbPool.QueryRow(ctx, `
		UPDATE custom_workflows
		   SET name = $2, steps = $3::jsonb, updated_at = NOW()
		 WHERE id = $1
		RETURNING id::text, name, base, COALESCE(created_by::text, ''), created_at, updated_at`,
		id, name, string(stepsJSON)).
		Scan(&wf.ID, &wf.Name, &wf.Base, &cb, &wf.CreatedAt, &wf.UpdatedAt)
	if err != nil {
		log.Printf("[WORKFLOWS] update %s failed: %v", id, err)
		http.Error(w, "Failed to update workflow", http.StatusInternalServerError)
		return
	}
	wf.CreatedBy = cb
	wf.Steps = steps
	wf.CanEdit = true

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(wf)
}

// HandleDeleteCustomWorkflow handles DELETE /workflows/{id}.
func HandleDeleteCustomWorkflow(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	id := strings.TrimSpace(mux.Vars(r)["id"])
	if _, err := uuid.Parse(id); err != nil {
		http.Error(w, "Invalid workflow ID", http.StatusBadRequest)
		return
	}

	var createdBy sql.NullString
	err := dbPool.QueryRow(ctx, `SELECT created_by::text FROM custom_workflows WHERE id = $1`, id).Scan(&createdBy)
	if errors.Is(err, pgx.ErrNoRows) {
		http.Error(w, "Workflow not found", http.StatusNotFound)
		return
	}
	if err != nil {
		http.Error(w, "Failed to load workflow", http.StatusInternalServerError)
		return
	}

	user := AuthUserFromContext(ctx)
	if user != nil && !user.IsAdmin() && (!createdBy.Valid || createdBy.String != user.ID) {
		WriteError(w, http.StatusForbidden, "forbidden", "Only the creator or an admin can delete this workflow")
		return
	}

	if err := deleteCustomWorkflow(ctx, id); err != nil {
		log.Printf("[WORKFLOWS] delete %s failed: %v", id, err)
		http.Error(w, "Failed to delete workflow", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(map[string]interface{}{"deleted": true, "id": id})
}

// deleteCustomWorkflow removes a workflow and takes it out of the child steps of the others. A step
// that names no workflow uses the default one.
func deleteCustomWorkflow(ctx context.Context, id string) error {
	tx, err := dbPool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, `
		UPDATE custom_workflows cw
		   SET steps = (SELECT jsonb_agg(CASE WHEN LOWER(e.step->>'workflow_id') = LOWER($1::text)
		                                      THEN e.step - 'workflow_id' ELSE e.step END ORDER BY e.n)
		                  FROM jsonb_array_elements(cw.steps) WITH ORDINALITY AS e(step, n)),
		       updated_at = NOW()
		 WHERE jsonb_typeof(cw.steps) = 'array'
		   AND EXISTS (SELECT 1 FROM jsonb_array_elements(cw.steps) AS s(step)
		                WHERE LOWER(s.step->>'workflow_id') = LOWER($1::text))`, id); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `DELETE FROM custom_workflows WHERE id = $1::uuid`, id); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// HandleSetScopeTargetWorkflow handles PUT /scopetarget/{id}/workflow.
// Assigns a matching custom workflow or clears back to default (workflow_id: null). Never deletes results.
func HandleSetScopeTargetWorkflow(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	targetID := strings.TrimSpace(mux.Vars(r)["id"])
	if _, err := uuid.Parse(targetID); err != nil {
		http.Error(w, "Invalid scope target ID", http.StatusBadRequest)
		return
	}

	var payload struct {
		WorkflowID *string `json:"workflow_id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
		http.Error(w, "Invalid request body", http.StatusBadRequest)
		return
	}

	var targetType string
	err := dbPool.QueryRow(ctx, `SELECT type FROM scope_targets WHERE id = $1`, targetID).Scan(&targetType)
	if errors.Is(err, pgx.ErrNoRows) {
		http.Error(w, "Scope target not found", http.StatusNotFound)
		return
	}
	if err != nil {
		http.Error(w, "Failed to load scope target", http.StatusInternalServerError)
		return
	}

	var wfParam interface{}
	var outWfID *string
	if payload.WorkflowID != nil {
		wfID := strings.TrimSpace(*payload.WorkflowID)
		if wfID != "" {
			if _, perr := uuid.Parse(wfID); perr != nil {
				http.Error(w, "Invalid workflow_id", http.StatusBadRequest)
				return
			}
			var wfBase string
			err := dbPool.QueryRow(ctx, `SELECT base FROM custom_workflows WHERE id = $1`, wfID).Scan(&wfBase)
			if errors.Is(err, pgx.ErrNoRows) {
				http.Error(w, "Workflow not found", http.StatusNotFound)
				return
			}
			if err != nil {
				http.Error(w, "Failed to look up workflow", http.StatusInternalServerError)
				return
			}
			if !strings.EqualFold(wfBase, targetType) {
				http.Error(w, "Workflow base "+wfBase+" does not match target type "+targetType, http.StatusBadRequest)
				return
			}
			wfParam = wfID
			outWfID = &wfID
		}
	}

	if _, err := dbPool.Exec(ctx, `UPDATE scope_targets SET workflow_id = $1 WHERE id = $2`, wfParam, targetID); err != nil {
		log.Printf("[WORKFLOWS] assign target %s failed: %v", targetID, err)
		http.Error(w, "Failed to update target workflow", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(map[string]interface{}{
		"id":          targetID,
		"workflow_id": outWfID,
	})
}

// TargetWorkflowFilter summarizes which sections and tools a target's custom workflow keeps on.
// A nil pointer means the target uses the default workflow and nothing is filtered out.
type TargetWorkflowFilter struct {
	IncludedSections  map[string]bool
	OffToolsBySection map[string]map[string]bool
}

// ShouldSkip reports whether an Auto scan step belonging to sectionID (and optional toolKey)
// is excluded by the target's custom workflow.
func (f *TargetWorkflowFilter) ShouldSkip(sectionID, toolKey string) bool {
	if f == nil || sectionID == "" {
		return false
	}
	if !f.IncludedSections[sectionID] {
		return true
	}
	if toolKey != "" {
		if offSet := f.OffToolsBySection[sectionID]; offSet != nil && offSet[toolKey] {
			return true
		}
	}
	return false
}

// LoadTargetWorkflowFilter reads a target's assigned custom workflow (if any) for Auto scan filtering.
func LoadTargetWorkflowFilter(ctx context.Context, targetID string) (*TargetWorkflowFilter, error) {
	if dbPool == nil || strings.TrimSpace(targetID) == "" {
		return nil, nil
	}
	var stepsRaw []byte
	err := dbPool.QueryRow(ctx, `
		SELECT cw.steps
		  FROM scope_targets st
		  JOIN custom_workflows cw ON cw.id = st.workflow_id
		 WHERE st.id = $1`, targetID).Scan(&stepsRaw)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}

	var steps []CustomWorkflowStep
	if err := json.Unmarshal(stepsRaw, &steps); err != nil {
		return nil, err
	}
	filter := &TargetWorkflowFilter{
		IncludedSections:  make(map[string]bool, len(steps)),
		OffToolsBySection: make(map[string]map[string]bool),
	}
	for _, s := range steps {
		id := strings.TrimSpace(s.ID)
		if id == "" {
			continue
		}
		filter.IncludedSections[id] = true
		if len(s.OffTools) > 0 {
			m := make(map[string]bool, len(s.OffTools))
			for _, tk := range s.OffTools {
				if t := strings.TrimSpace(tk); t != "" {
					m[t] = true
				}
			}
			filter.OffToolsBySection[id] = m
		}
	}
	return filter, nil
}
