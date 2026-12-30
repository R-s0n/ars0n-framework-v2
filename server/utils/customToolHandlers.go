package utils

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/gorilla/mux"
	"github.com/jackc/pgx/v5"
)

func requireCustomToolsFeature(w http.ResponseWriter, r *http.Request) bool {
	if !CustomToolsEnabled() {
		http.NotFound(w, r)
		return false
	}
	return true
}

func loadCustomToolUsedInWorkflows(ctx context.Context, toolID string) ([]string, error) {
	rows, err := dbPool.Query(ctx, `
		SELECT DISTINCT name
		FROM custom_workflows
		WHERE EXISTS (
			SELECT 1 FROM jsonb_array_elements(steps) AS st
			WHERE EXISTS (
				SELECT 1 FROM jsonb_array_elements(COALESCE(st->'tools', '[]'::jsonb)) AS t
				WHERE t->>'tool_id' = $1
			) OR EXISTS (
				SELECT 1 FROM jsonb_array_elements(COALESCE(st->'own_tools', '[]'::jsonb)) AS t
				WHERE t->>'tool_id' = $1
			)
		)
		ORDER BY name ASC`, toolID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var names []string
	for rows.Next() {
		var name string
		if rows.Scan(&name) == nil && name != "" {
			names = append(names, name)
		}
	}
	return names, nil
}

func loadCustomToolByID(ctx context.Context, id string) (*CustomToolRecord, error) {
	var rec CustomToolRecord
	var specRaw, argvRaw []byte
	var createdBy *string
	err := dbPool.QueryRow(ctx, `
		SELECT id::text, slug, spec, argv, image, version, created_by::text, created_at, updated_at
		FROM custom_tools WHERE id = $1::uuid`, id).Scan(
		&rec.ID, &rec.Slug, &specRaw, &argvRaw, &rec.Image, &rec.Version, &createdBy, &rec.CreatedAt, &rec.UpdatedAt,
	)
	if err != nil {
		return nil, err
	}
	_ = json.Unmarshal(specRaw, &rec.Spec)
	_ = json.Unmarshal(argvRaw, &rec.Argv)
	if createdBy != nil {
		rec.CreatedBy = *createdBy
	}
	rec.Workflows, _ = CustomToolWorkflows(rec.Spec.Takes, rec.Spec.Gives)
	return &rec, nil
}

func loadAllCustomToolsMap(ctx context.Context, q interface {
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
}) (map[string]CustomToolRecord, error) {
	out := map[string]CustomToolRecord{}
	if q == nil {
		return out, nil
	}
	rows, err := q.Query(ctx, `
		SELECT id::text, slug, spec, argv, image, version, created_by::text, created_at, updated_at
		FROM custom_tools
		ORDER BY created_at ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var rec CustomToolRecord
		var specRaw, argvRaw []byte
		var createdBy *string
		if serr := rows.Scan(&rec.ID, &rec.Slug, &specRaw, &argvRaw, &rec.Image, &rec.Version, &createdBy, &rec.CreatedAt, &rec.UpdatedAt); serr != nil {
			continue
		}
		_ = json.Unmarshal(specRaw, &rec.Spec)
		_ = json.Unmarshal(argvRaw, &rec.Argv)
		if createdBy != nil {
			rec.CreatedBy = *createdBy
		}
		rec.Workflows, _ = CustomToolWorkflows(rec.Spec.Takes, rec.Spec.Gives)
		out[rec.ID] = rec
	}
	return out, nil
}

func ensureUniqueCustomToolSlug(ctx context.Context, baseName, excludeID string) (string, error) {
	base := MakeCustomToolSlug(baseName)
	for i := 0; i < 1000; i++ {
		cand := base
		if i > 0 {
			cand = fmt.Sprintf("%s-%d", base, i+1)
		}
		var exists bool
		var err error
		if excludeID != "" {
			err = dbPool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM custom_tools WHERE slug = $1 AND id <> $2::uuid)`, cand, excludeID).Scan(&exists)
		} else {
			err = dbPool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM custom_tools WHERE slug = $1)`, cand).Scan(&exists)
		}
		if err != nil {
			return "", err
		}
		if !exists {
			return cand, nil
		}
	}
	return base + "-" + uuid.New().String()[:8], nil
}

// HandleListCustomTools answers GET /custom-tools (signed-in users).
func HandleListCustomTools(w http.ResponseWriter, r *http.Request) {
	if !requireCustomToolsFeature(w, r) {
		return
	}
	ctx := r.Context()
	byID, err := loadAllCustomToolsMap(ctx, dbPool)
	if err != nil {
		WriteError(w, http.StatusInternalServerError, "db_error", "Failed loading custom tools")
		return
	}

	// Load usage map across custom_workflows in one query.
	usedByTool := map[string][]string{}
	wfRows, werr := dbPool.Query(ctx, `SELECT name, steps FROM custom_workflows ORDER BY name ASC`)
	if werr == nil {
		defer wfRows.Close()
		for wfRows.Next() {
			var wfName string
			var stepsRaw []byte
			if wfRows.Scan(&wfName, &stepsRaw) != nil {
				continue
			}
			var steps []CustomWorkflowStep
			if json.Unmarshal(stepsRaw, &steps) != nil {
				continue
			}
			seenForWf := map[string]bool{}
			for _, st := range steps {
				for _, ref := range st.Tools {
					if ref.ToolID != "" && !seenForWf[ref.ToolID] {
						seenForWf[ref.ToolID] = true
						usedByTool[ref.ToolID] = append(usedByTool[ref.ToolID], wfName)
					}
				}
				for _, ref := range st.OwnTools {
					if ref.ToolID != "" && !seenForWf[ref.ToolID] {
						seenForWf[ref.ToolID] = true
						usedByTool[ref.ToolID] = append(usedByTool[ref.ToolID], wfName)
					}
				}
			}
		}
	}

	list := make([]CustomToolRecord, 0, len(byID))
	for _, rec := range byID {
		rec.UsedIn = usedByTool[rec.ID]
		list = append(list, rec)
	}
	sort.Slice(list, func(i, j int) bool {
		return strings.ToLower(list[i].Spec.Name) < strings.ToLower(list[j].Spec.Name)
	})
	WriteJSON(w, http.StatusOK, map[string]interface{}{"tools": list})
}

// HandleLookupCustomToolImage answers POST /custom-tools/lookup (admin only).
func HandleLookupCustomToolImage(w http.ResponseWriter, r *http.Request) {
	if !requireCustomToolsFeature(w, r) {
		return
	}
	var req struct {
		Image string `json:"image"`
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, 8*1024))
	if err != nil {
		WriteError(w, http.StatusBadRequest, "invalid_body", "Could not read request body")
		return
	}
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil || strings.TrimSpace(req.Image) == "" {
		WriteError(w, http.StatusBadRequest, "invalid_image", "Provide a public Docker image reference")
		return
	}

	res, err := brokerCustomPullFunc(r.Context(), strings.TrimSpace(req.Image))
	if err != nil {
		WriteError(w, http.StatusBadRequest, "lookup_failed", err.Error())
		return
	}

	if user := AuthUserFromContext(r.Context()); user != nil {
		RecordSecurityAudit(r.Context(), user.ID, "custom_tool_image_lookup", "custom_tool", res.PinnedImage, ClientIPFromRequest(r), map[string]interface{}{
			"image":      res.Image,
			"digest":     res.Digest,
			"size_bytes": res.SizeBytes,
		})
	}
	WriteJSON(w, http.StatusOK, res)
}

// HandleTestCustomTool answers POST /custom-tools/test (admin only, "Try it").
func HandleTestCustomTool(w http.ResponseWriter, r *http.Request) {
	if !requireCustomToolsFeature(w, r) {
		return
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, maxCustomToolSpecBytes+8192))
	if err != nil {
		WriteError(w, http.StatusBadRequest, "invalid_body", "Could not read request body")
		return
	}
	var req struct {
		ScopeTargetID string                 `json:"scope_target_id"`
		Spec          json.RawMessage        `json:"spec"`
		Settings      map[string]interface{} `json:"settings,omitempty"`
	}
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		WriteError(w, http.StatusBadRequest, "invalid_body", "Invalid JSON body: "+err.Error())
		return
	}
	targetID := strings.TrimSpace(req.ScopeTargetID)
	if _, uerr := uuid.Parse(targetID); uerr != nil {
		WriteError(w, http.StatusBadRequest, "invalid_scope_target_id", "A valid scope_target_id is required to try the tool")
		return
	}
	spec, argv, pinnedImg, verr := DecodeStrictCustomToolSpec(req.Spec)
	if verr != nil {
		WriteError(w, http.StatusBadRequest, "invalid_spec", verr.Error())
		return
	}

	res, code, err := RunCustomToolTry(r.Context(), spec, argv, pinnedImg, targetID, req.Settings)
	if err != nil {
		WriteError(w, code, "try_failed", err.Error())
		return
	}
	if user := AuthUserFromContext(r.Context()); user != nil {
		RecordSecurityAudit(r.Context(), user.ID, "custom_tool_tested", "custom_tool", pinnedImg, ClientIPFromRequest(r), map[string]interface{}{
			"scope_target_id": targetID,
			"name":            spec.Name,
			"inputs":          len(res.InputsUsed),
			"parsed":          len(res.ParsedItems),
		})
	}
	WriteJSON(w, http.StatusOK, res)
}

// HandleCreateCustomTool answers POST /custom-tools (admin only).
func HandleCreateCustomTool(w http.ResponseWriter, r *http.Request) {
	if !requireCustomToolsFeature(w, r) {
		return
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, maxCustomToolSpecBytes+1))
	if err != nil {
		WriteError(w, http.StatusBadRequest, "invalid_body", "Could not read request body")
		return
	}
	spec, argv, pinnedImg, verr := DecodeStrictCustomToolSpec(raw)
	if verr != nil {
		WriteError(w, http.StatusBadRequest, "invalid_spec", verr.Error())
		return
	}

	ctx := r.Context()
	slug, err := ensureUniqueCustomToolSlug(ctx, spec.Name, "")
	if err != nil {
		WriteError(w, http.StatusInternalServerError, "db_error", "Failed allocating tool slug")
		return
	}

	id := uuid.New().String()
	specJSON, _ := json.Marshal(spec)
	argvJSON, _ := json.Marshal(argv)
	var createdBy interface{}
	user := AuthUserFromContext(ctx)
	if user != nil {
		if _, uerr := uuid.Parse(user.ID); uerr == nil {
			createdBy = user.ID
		}
	}

	var createdAt, updatedAt time.Time
	err = dbPool.QueryRow(ctx, `
		INSERT INTO custom_tools (id, slug, spec, argv, image, version, created_by)
		VALUES ($1::uuid, $2, $3::jsonb, $4::jsonb, $5, 1, $6)
		RETURNING created_at, updated_at`,
		id, slug, string(specJSON), string(argvJSON), pinnedImg, createdBy,
	).Scan(&createdAt, &updatedAt)
	if err != nil {
		log.Printf("[CUSTOM-TOOLS] create failed: %v", err)
		WriteError(w, http.StatusInternalServerError, "db_error", "Failed saving custom tool")
		return
	}

	if user != nil {
		RecordSecurityAudit(ctx, user.ID, "custom_tool_created", "custom_tool", id, ClientIPFromRequest(r), map[string]interface{}{
			"slug":  slug,
			"name":  spec.Name,
			"image": pinnedImg,
		})
	}

	wfs, _ := CustomToolWorkflows(spec.Takes, spec.Gives)
	WriteJSON(w, http.StatusCreated, CustomToolRecord{
		ID:        id,
		Slug:      slug,
		Spec:      spec,
		Argv:      argv,
		Image:     pinnedImg,
		Version:   1,
		Workflows: wfs,
		CreatedAt: createdAt,
		UpdatedAt: updatedAt,
	})
}

// HandleUpdateCustomTool answers PUT /custom-tools/{id} (admin only). Bumps version.
func HandleUpdateCustomTool(w http.ResponseWriter, r *http.Request) {
	if !requireCustomToolsFeature(w, r) {
		return
	}
	id := strings.TrimSpace(mux.Vars(r)["id"])
	if _, err := uuid.Parse(id); err != nil {
		WriteError(w, http.StatusBadRequest, "invalid_id", "Invalid custom tool ID")
		return
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, maxCustomToolSpecBytes+1))
	if err != nil {
		WriteError(w, http.StatusBadRequest, "invalid_body", "Could not read request body")
		return
	}
	spec, argv, pinnedImg, verr := DecodeStrictCustomToolSpec(raw)
	if verr != nil {
		WriteError(w, http.StatusBadRequest, "invalid_spec", verr.Error())
		return
	}

	ctx := r.Context()
	existing, err := loadCustomToolByID(ctx, id)
	if errors.Is(err, pgx.ErrNoRows) {
		WriteError(w, http.StatusNotFound, "not_found", "Custom tool not found")
		return
	}
	if err != nil {
		WriteError(w, http.StatusInternalServerError, "db_error", "Failed loading custom tool")
		return
	}

	// Ensure changing takes/gives does not break any workflow that already references this tool.
	newWfs, _ := CustomToolWorkflows(spec.Takes, spec.Gives)
	newWfSet := make(map[string]bool, len(newWfs))
	for _, wName := range newWfs {
		newWfSet[wName] = true
	}
	wfRows, werr := dbPool.Query(ctx, `
		SELECT name, base FROM custom_workflows
		WHERE EXISTS (
			SELECT 1 FROM jsonb_array_elements(steps) AS st
			WHERE EXISTS (
				SELECT 1 FROM jsonb_array_elements(COALESCE(st->'tools', '[]'::jsonb)) AS t
				WHERE t->>'tool_id' = $1
			) OR EXISTS (
				SELECT 1 FROM jsonb_array_elements(COALESCE(st->'own_tools', '[]'::jsonb)) AS t
				WHERE t->>'tool_id' = $1
			)
		) ORDER BY name ASC`, id)
	if werr == nil {
		defer wfRows.Close()
		var incompatible []string
		for wfRows.Next() {
			var wfName, wfBase string
			if wfRows.Scan(&wfName, &wfBase) == nil && !newWfSet[strings.ToLower(strings.TrimSpace(wfBase))] {
				incompatible = append(incompatible, wfName)
			}
		}
		if len(incompatible) > 0 {
			WriteError(w, http.StatusConflict, "workflow_type_mismatch",
				"Changing takes or gives would break these workflows: "+strings.Join(incompatible, ", ")+".")
			return
		}
	}

	specJSON, _ := json.Marshal(spec)
	argvJSON, _ := json.Marshal(argv)
	var newVersion int
	var updatedAt time.Time
	err = dbPool.QueryRow(ctx, `
		UPDATE custom_tools
		SET spec = $2::jsonb, argv = $3::jsonb, image = $4, version = version + 1, updated_at = NOW()
		WHERE id = $1::uuid
		RETURNING version, updated_at`,
		id, string(specJSON), string(argvJSON), pinnedImg,
	).Scan(&newVersion, &updatedAt)
	if err != nil {
		WriteError(w, http.StatusInternalServerError, "db_error", "Failed updating custom tool")
		return
	}

	if user := AuthUserFromContext(ctx); user != nil {
		RecordSecurityAudit(ctx, user.ID, "custom_tool_updated", "custom_tool", id, ClientIPFromRequest(r), map[string]interface{}{
			"slug":    existing.Slug,
			"name":    spec.Name,
			"image":   pinnedImg,
			"version": newVersion,
		})
	}

	existing.Spec = spec
	existing.Argv = argv
	existing.Image = pinnedImg
	existing.Version = newVersion
	existing.Workflows = newWfs
	existing.UpdatedAt = updatedAt
	WriteJSON(w, http.StatusOK, existing)
}

// HandleDeleteCustomTool answers DELETE /custom-tools/{id} (admin only).
// Refuses with 409 listing workflow names if referenced by any custom workflow.
func HandleDeleteCustomTool(w http.ResponseWriter, r *http.Request) {
	if !requireCustomToolsFeature(w, r) {
		return
	}
	id := strings.TrimSpace(mux.Vars(r)["id"])
	if _, err := uuid.Parse(id); err != nil {
		WriteError(w, http.StatusBadRequest, "invalid_id", "Invalid custom tool ID")
		return
	}
	ctx := r.Context()
	existing, err := loadCustomToolByID(ctx, id)
	if errors.Is(err, pgx.ErrNoRows) {
		WriteError(w, http.StatusNotFound, "not_found", "Custom tool not found")
		return
	}
	if err != nil {
		WriteError(w, http.StatusInternalServerError, "db_error", "Failed loading custom tool")
		return
	}

	usedIn, err := loadCustomToolUsedInWorkflows(ctx, id)
	if err != nil {
		WriteError(w, http.StatusInternalServerError, "db_error", "Failed checking workflow references")
		return
	}
	if len(usedIn) > 0 {
		WriteJSON(w, http.StatusConflict, map[string]interface{}{
			"error":     "tool_in_use",
			"message":   "This tool is used inside: " + strings.Join(usedIn, ", ") + ". Remove it there before deleting.",
			"workflows": usedIn,
		})
		return
	}

	if _, err := dbPool.Exec(ctx, `DELETE FROM custom_tools WHERE id = $1::uuid`, id); err != nil {
		WriteError(w, http.StatusInternalServerError, "db_error", "Failed deleting custom tool")
		return
	}
	if user := AuthUserFromContext(ctx); user != nil {
		RecordSecurityAudit(ctx, user.ID, "custom_tool_deleted", "custom_tool", id, ClientIPFromRequest(r), map[string]interface{}{
			"slug":  existing.Slug,
			"name":  existing.Spec.Name,
			"image": existing.Image,
		})
	}
	WriteJSON(w, http.StatusOK, map[string]interface{}{"deleted": id})
}

func validateCustomStepPayload(ctx context.Context, raw []byte) (string, string, []CustomStepToolRef, error) {
	var req struct {
		Title string              `json:"title"`
		Note  string              `json:"note"`
		Tools []CustomStepToolRef `json:"tools"`
	}
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		return "", "", nil, fmt.Errorf("invalid step payload: %w", err)
	}
	title := cleanPlainText(req.Title, false)
	if n := len([]rune(title)); n < 1 || n > maxCustomStepTitleRunes {
		return "", "", nil, fmt.Errorf("step title must be between 1 and %d characters", maxCustomStepTitleRunes)
	}
	note := cleanPlainText(req.Note, true)
	if len([]rune(note)) > maxManualStepNoteRunes {
		return "", "", nil, fmt.Errorf("step note cannot exceed %d characters", maxManualStepNoteRunes)
	}
	if len(req.Tools) > maxCustomStepTools {
		return "", "", nil, fmt.Errorf("a step can have at most %d tools", maxCustomStepTools)
	}
	toolsByID, err := loadAllCustomToolsMap(ctx, dbPool)
	if err != nil {
		return "", "", nil, errors.New("failed checking tools")
	}
	cleaned := make([]CustomStepToolRef, 0, len(req.Tools))
	seen := map[string]bool{}
	for _, ref := range req.Tools {
		tid := strings.TrimSpace(ref.ToolID)
		if _, uerr := uuid.Parse(tid); uerr != nil {
			return "", "", nil, fmt.Errorf("invalid tool_id %q", ref.ToolID)
		}
		if seen[tid] {
			continue
		}
		toolRec, ok := toolsByID[tid]
		if !ok {
			return "", "", nil, fmt.Errorf("custom tool %q was not found", tid)
		}
		normSettings, serr := ValidateCustomToolSettingValues(toolRec.Spec, ref.Settings)
		if serr != nil {
			return "", "", nil, fmt.Errorf("tool %q settings: %w", toolRec.Spec.Name, serr)
		}
		seen[tid] = true
		cleaned = append(cleaned, CustomStepToolRef{ToolID: tid, Settings: normSettings})
	}
	return title, note, cleaned, nil
}

// HandleListCustomSteps answers GET /custom-steps (signed-in users).
func HandleListCustomSteps(w http.ResponseWriter, r *http.Request) {
	if !requireCustomToolsFeature(w, r) {
		return
	}
	rows, err := dbPool.Query(r.Context(), `
		SELECT id::text, title, note, tools, created_by::text, created_at, updated_at
		FROM custom_steps
		ORDER BY lower(title) ASC`)
	if err != nil {
		WriteError(w, http.StatusInternalServerError, "db_error", "Failed loading custom steps")
		return
	}
	defer rows.Close()
	list := make([]CustomStepTemplate, 0)
	for rows.Next() {
		var s CustomStepTemplate
		var toolsRaw []byte
		var createdBy *string
		if rows.Scan(&s.ID, &s.Title, &s.Note, &toolsRaw, &createdBy, &s.CreatedAt, &s.UpdatedAt) != nil {
			continue
		}
		_ = json.Unmarshal(toolsRaw, &s.Tools)
		if s.Tools == nil {
			s.Tools = []CustomStepToolRef{}
		}
		if createdBy != nil {
			s.CreatedBy = *createdBy
		}
		list = append(list, s)
	}
	WriteJSON(w, http.StatusOK, map[string]interface{}{"steps": list})
}

// HandleCreateCustomStep answers POST /custom-steps (admin only).
func HandleCreateCustomStep(w http.ResponseWriter, r *http.Request) {
	if !requireCustomToolsFeature(w, r) {
		return
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, 64*1024))
	if err != nil {
		WriteError(w, http.StatusBadRequest, "invalid_body", "Could not read body")
		return
	}
	ctx := r.Context()
	title, note, tools, verr := validateCustomStepPayload(ctx, raw)
	if verr != nil {
		WriteError(w, http.StatusBadRequest, "invalid_step", verr.Error())
		return
	}
	id := uuid.New().String()
	toolsJSON, _ := json.Marshal(tools)
	var createdBy interface{}
	if user := AuthUserFromContext(ctx); user != nil {
		if _, uerr := uuid.Parse(user.ID); uerr == nil {
			createdBy = user.ID
		}
	}
	var createdAt, updatedAt time.Time
	err = dbPool.QueryRow(ctx, `
		INSERT INTO custom_steps (id, title, note, tools, created_by)
		VALUES ($1::uuid, $2, $3, $4::jsonb, $5)
		RETURNING created_at, updated_at`,
		id, title, note, string(toolsJSON), createdBy,
	).Scan(&createdAt, &updatedAt)
	if err != nil {
		WriteError(w, http.StatusInternalServerError, "db_error", "Failed saving custom step")
		return
	}
	WriteJSON(w, http.StatusCreated, CustomStepTemplate{
		ID:        id,
		Title:     title,
		Note:      note,
		Tools:     tools,
		CreatedAt: createdAt,
		UpdatedAt: updatedAt,
	})
}

// HandleUpdateCustomStep answers PUT /custom-steps/{id} (admin only).
func HandleUpdateCustomStep(w http.ResponseWriter, r *http.Request) {
	if !requireCustomToolsFeature(w, r) {
		return
	}
	id := strings.TrimSpace(mux.Vars(r)["id"])
	if _, err := uuid.Parse(id); err != nil {
		WriteError(w, http.StatusBadRequest, "invalid_id", "Invalid custom step ID")
		return
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, 64*1024))
	if err != nil {
		WriteError(w, http.StatusBadRequest, "invalid_body", "Could not read body")
		return
	}
	ctx := r.Context()
	title, note, tools, verr := validateCustomStepPayload(ctx, raw)
	if verr != nil {
		WriteError(w, http.StatusBadRequest, "invalid_step", verr.Error())
		return
	}
	toolsJSON, _ := json.Marshal(tools)
	var createdAt, updatedAt time.Time
	err = dbPool.QueryRow(ctx, `
		UPDATE custom_steps SET title = $2, note = $3, tools = $4::jsonb, updated_at = NOW()
		WHERE id = $1::uuid
		RETURNING created_at, updated_at`,
		id, title, note, string(toolsJSON),
	).Scan(&createdAt, &updatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		WriteError(w, http.StatusNotFound, "not_found", "Custom step not found")
		return
	}
	if err != nil {
		WriteError(w, http.StatusInternalServerError, "db_error", "Failed updating custom step")
		return
	}
	WriteJSON(w, http.StatusOK, CustomStepTemplate{
		ID:        id,
		Title:     title,
		Note:      note,
		Tools:     tools,
		CreatedAt: createdAt,
		UpdatedAt: updatedAt,
	})
}

// HandleDeleteCustomStep answers DELETE /custom-steps/{id} (admin only).
func HandleDeleteCustomStep(w http.ResponseWriter, r *http.Request) {
	if !requireCustomToolsFeature(w, r) {
		return
	}
	id := strings.TrimSpace(mux.Vars(r)["id"])
	if _, err := uuid.Parse(id); err != nil {
		WriteError(w, http.StatusBadRequest, "invalid_id", "Invalid custom step ID")
		return
	}
	tag, err := dbPool.Exec(r.Context(), `DELETE FROM custom_steps WHERE id = $1::uuid`, id)
	if err != nil {
		WriteError(w, http.StatusInternalServerError, "db_error", "Failed deleting custom step")
		return
	}
	if tag.RowsAffected() == 0 {
		WriteError(w, http.StatusNotFound, "not_found", "Custom step not found")
		return
	}
	WriteJSON(w, http.StatusOK, map[string]interface{}{"deleted": id})
}

// verifyToolInTargetWorkflowStep checks that toolID is actually configured in stepKey of targetID's
// active workflow (including inside nested same-target custom workflows up to depth 5) and returns
// the step's saved per-step settings for that tool.
func verifyToolInTargetWorkflowStep(
	ctx context.Context,
	targetType string,
	workflowID *string,
	tool CustomToolRecord,
	stepKey string,
) (map[string]interface{}, bool) {
	if workflowID == nil || strings.TrimSpace(*workflowID) == "" {
		return nil, false
	}
	rootWfID := strings.TrimSpace(*workflowID)
	targetBase := strings.ToLower(strings.TrimSpace(targetType))

	// Load all custom workflows for traversal.
	rows, err := dbPool.Query(ctx, `SELECT id::text, base, steps FROM custom_workflows`)
	if err != nil {
		return nil, false
	}
	defer rows.Close()
	type wfLite struct {
		Base  string
		Steps []CustomWorkflowStep
	}
	wfs := map[string]wfLite{}
	for rows.Next() {
		var id, base string
		var stepsRaw []byte
		if rows.Scan(&id, &base, &stepsRaw) != nil {
			continue
		}
		var steps []CustomWorkflowStep
		_ = json.Unmarshal(stepsRaw, &steps)
		wfs[id] = wfLite{Base: strings.ToLower(strings.TrimSpace(base)), Steps: steps}
	}

	visited := map[string]bool{}
	var search func(wfID string, depth int) (map[string]interface{}, bool)
	search = func(wfID string, depth int) (map[string]interface{}, bool) {
		if depth > maxWorkflowNestingLevels || visited[wfID] {
			return nil, false
		}
		visited[wfID] = true
		wf, ok := wfs[wfID]
		if !ok || wf.Base != targetBase {
			return nil, false
		}
		for _, st := range wf.Steps {
			kind := strings.ToLower(strings.TrimSpace(st.Kind))
			switch kind {
			case "custom":
				expected := "custom/" + wfID + "/" + st.ID + "/" + tool.Slug
				if expected == stepKey {
					for _, ref := range st.Tools {
						if ref.ToolID == tool.ID {
							return ref.Settings, true
						}
					}
				}
			case "workflow":
				if st.WorkflowID != nil && strings.TrimSpace(*st.WorkflowID) != "" {
					if settings, found := search(strings.TrimSpace(*st.WorkflowID), depth+1); found {
						return settings, true
					}
				}
			case "":
				expected := targetBase + "/" + st.ID + "/own-" + tool.Slug
				expectedShort := st.ID + "/own-" + tool.Slug
				if stepKey == expected || stepKey == expectedShort {
					for _, ref := range st.OwnTools {
						if ref.ToolID == tool.ID {
							return ref.Settings, true
						}
					}
				}
			}
		}
		return nil, false
	}

	return search(rootWfID, 1)
}

// HandleRunCustomTool answers POST /scopetarget/{id}/custom-tools/{tool_id}/run.
// Caller must be allowed to start scans on target {id}, and the tool must belong to step_key
// inside the target's active workflow.
func HandleRunCustomTool(w http.ResponseWriter, r *http.Request) {
	if !requireCustomToolsFeature(w, r) {
		return
	}
	ctx := r.Context()
	vars := mux.Vars(r)
	targetID := strings.TrimSpace(vars["id"])
	toolID := strings.TrimSpace(vars["tool_id"])
	if _, err := uuid.Parse(targetID); err != nil {
		WriteError(w, http.StatusBadRequest, "invalid_scope_target_id", "Invalid scope target ID")
		return
	}
	if _, err := uuid.Parse(toolID); err != nil {
		WriteError(w, http.StatusBadRequest, "invalid_tool_id", "Invalid custom tool ID")
		return
	}

	var req struct {
		StepKey  string                 `json:"step_key"`
		Settings map[string]interface{} `json:"settings,omitempty"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 32*1024)).Decode(&req); err != nil {
		WriteError(w, http.StatusBadRequest, "invalid_body", "Invalid JSON body")
		return
	}
	stepKey := strings.TrimSpace(req.StepKey)
	if stepKey == "" || len(stepKey) > 160 {
		WriteError(w, http.StatusBadRequest, "invalid_step_key", "step_key is required")
		return
	}

	var targetType, targetValue string
	var workflowID *string
	err := dbPool.QueryRow(ctx, `SELECT type, scope_target, workflow_id::text FROM scope_targets WHERE id = $1::uuid`, targetID).
		Scan(&targetType, &targetValue, &workflowID)
	if errors.Is(err, pgx.ErrNoRows) {
		WriteError(w, http.StatusNotFound, "not_found", "Scope target not found")
		return
	}
	if err != nil {
		WriteError(w, http.StatusInternalServerError, "db_error", "Failed loading scope target")
		return
	}

	tool, err := loadCustomToolByID(ctx, toolID)
	if errors.Is(err, pgx.ErrNoRows) {
		WriteError(w, http.StatusNotFound, "not_found", "Custom tool not found")
		return
	}
	if err != nil {
		WriteError(w, http.StatusInternalServerError, "db_error", "Failed loading custom tool")
		return
	}

	stepSettings, inStep := verifyToolInTargetWorkflowStep(ctx, targetType, workflowID, *tool, stepKey)
	if !inStep {
		WriteError(w, http.StatusForbidden, "tool_not_in_step", "This tool is not part of that step in this target's workflow.")
		return
	}

	// Normalize canonical step key (always prefix built-in keys with workflow base so progress matches).
	targetBase := strings.ToLower(strings.TrimSpace(targetType))
	canonicalStepKey := stepKey
	if !strings.HasPrefix(canonicalStepKey, "custom/") && !strings.HasPrefix(canonicalStepKey, targetBase+"/") {
		canonicalStepKey = targetBase + "/" + canonicalStepKey
	}

	mergedOverrides := map[string]interface{}{}
	for k, v := range stepSettings {
		mergedOverrides[k] = v
	}
	for k, v := range req.Settings {
		mergedOverrides[k] = v
	}
	normSettings, serr := ValidateCustomToolSettingValues(tool.Spec, mergedOverrides)
	if serr != nil {
		WriteError(w, http.StatusBadRequest, "invalid_settings", serr.Error())
		return
	}

	scanID := uuid.New().String()
	_, err = dbPool.Exec(ctx, `
		INSERT INTO custom_tool_runs
		  (scan_id, scope_target_id, tool_id, tool_slug, tool_name, tool_version, step_key, image, command, gives, status)
		VALUES
		  ($1::uuid, $2::uuid, $3::uuid, $4, $5, $6, $7, $8, '[]'::jsonb, $9, 'pending')`,
		scanID, targetID, tool.ID, tool.Slug, tool.Spec.Name, tool.Version, canonicalStepKey, tool.Image, tool.Spec.Gives,
	)
	if err != nil {
		WriteError(w, http.StatusInternalServerError, "db_error", "Failed starting custom tool run")
		return
	}

	go ExecuteCustomToolRun(scanID, targetID, targetType, targetValue, *tool, canonicalStepKey, normSettings)

	WriteJSON(w, http.StatusAccepted, map[string]interface{}{
		"scan_id":  scanID,
		"status":   "pending",
		"step_key": canonicalStepKey,
		"tool":     tool.Slug,
	})
}

// HandleListCustomToolRuns answers GET /scopetarget/{id}/custom-tools/runs (viewers of target {id}).
func HandleListCustomToolRuns(w http.ResponseWriter, r *http.Request) {
	if !requireCustomToolsFeature(w, r) {
		return
	}
	targetID := strings.TrimSpace(mux.Vars(r)["id"])
	if _, err := uuid.Parse(targetID); err != nil {
		WriteError(w, http.StatusBadRequest, "invalid_scope_target_id", "Invalid scope target ID")
		return
	}
	stepKeyFilter := strings.TrimSpace(r.URL.Query().Get("step_key"))
	toolSlugFilter := strings.TrimSpace(r.URL.Query().Get("tool_slug"))

	rows, err := dbPool.Query(r.Context(), `
		SELECT r.scan_id::text, r.scope_target_id::text, r.tool_id::text, r.tool_slug, r.tool_name,
		       r.tool_version, r.step_key, r.image, r.command, r.gives, r.status,
		       COALESCE(r.error, ''), COALESCE(r.execution_time, ''), r.created_at, r.finished_at,
		       (SELECT COUNT(*)::int FROM custom_tool_items i WHERE i.scan_id = r.scan_id)
		FROM custom_tool_runs r
		WHERE r.scope_target_id = $1::uuid
		  AND ($2 = '' OR r.step_key = $2)
		  AND ($3 = '' OR r.tool_slug = $3)
		ORDER BY r.created_at DESC
		LIMIT 100`,
		targetID, stepKeyFilter, toolSlugFilter,
	)
	if err != nil {
		WriteError(w, http.StatusInternalServerError, "db_error", "Failed loading custom tool runs")
		return
	}
	defer rows.Close()

	runs := make([]CustomToolRunRecord, 0)
	for rows.Next() {
		var rec CustomToolRunRecord
		var cmdRaw []byte
		if rows.Scan(
			&rec.ScanID, &rec.ScopeTargetID, &rec.ToolID, &rec.ToolSlug, &rec.ToolName,
			&rec.ToolVersion, &rec.StepKey, &rec.Image, &cmdRaw, &rec.Gives, &rec.Status,
			&rec.Error, &rec.ExecutionTime, &rec.CreatedAt, &rec.FinishedAt, &rec.ItemCount,
		) != nil {
			continue
		}
		_ = json.Unmarshal(cmdRaw, &rec.Command)
		runs = append(runs, rec)
	}
	WriteJSON(w, http.StatusOK, map[string]interface{}{"runs": runs})
}

// HandleGetCustomToolRun answers GET /scopetarget/{id}/custom-tools/runs/{scan_id} (viewers of target {id}).
func HandleGetCustomToolRun(w http.ResponseWriter, r *http.Request) {
	if !requireCustomToolsFeature(w, r) {
		return
	}
	vars := mux.Vars(r)
	targetID := strings.TrimSpace(vars["id"])
	scanID := strings.TrimSpace(vars["scan_id"])
	if _, err := uuid.Parse(targetID); err != nil {
		WriteError(w, http.StatusBadRequest, "invalid_scope_target_id", "Invalid scope target ID")
		return
	}
	if _, err := uuid.Parse(scanID); err != nil {
		WriteError(w, http.StatusBadRequest, "invalid_scan_id", "Invalid scan ID")
		return
	}

	var rec CustomToolRunRecord
	var cmdRaw []byte
	err := dbPool.QueryRow(r.Context(), `
		SELECT scan_id::text, scope_target_id::text, tool_id::text, tool_slug, tool_name,
		       tool_version, step_key, image, command, gives, status,
		       COALESCE(error, ''), COALESCE(stdout, ''), COALESCE(stderr, ''),
		       COALESCE(execution_time, ''), created_at, finished_at
		FROM custom_tool_runs
		WHERE scan_id = $1::uuid AND scope_target_id = $2::uuid`,
		scanID, targetID,
	).Scan(
		&rec.ScanID, &rec.ScopeTargetID, &rec.ToolID, &rec.ToolSlug, &rec.ToolName,
		&rec.ToolVersion, &rec.StepKey, &rec.Image, &cmdRaw, &rec.Gives, &rec.Status,
		&rec.Error, &rec.Stdout, &rec.Stderr, &rec.ExecutionTime, &rec.CreatedAt, &rec.FinishedAt,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		WriteError(w, http.StatusNotFound, "not_found", "Custom tool run not found")
		return
	}
	if err != nil {
		WriteError(w, http.StatusInternalServerError, "db_error", "Failed loading custom tool run")
		return
	}
	_ = json.Unmarshal(cmdRaw, &rec.Command)

	itemRows, ierr := dbPool.Query(r.Context(), `SELECT value FROM custom_tool_items WHERE scan_id = $1::uuid ORDER BY id ASC`, scanID)
	if ierr == nil {
		defer itemRows.Close()
		items := make([]string, 0)
		for itemRows.Next() {
			var v string
			if itemRows.Scan(&v) == nil {
				items = append(items, v)
			}
		}
		rec.Items = items
		rec.ItemCount = len(items)
	}
	WriteJSON(w, http.StatusOK, rec)
}
