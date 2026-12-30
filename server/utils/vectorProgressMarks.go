package utils

import (
	"context"
	"log"
	"strings"

	"github.com/google/uuid"
)

// RefreshVectorNothingMarks recomputes vector eligibility for all attack tools on one URL target
// and persists "nothing" marks in workflow_step_marks whenever an attack tool has zero eligible
// vectors (after attack vectors exist or vector consolidation has run), removing any stale
// "nothing" mark as soon as eligible vectors appear. Never overwrites user "skipped" or "done" marks.
func RefreshVectorNothingMarks(ctx context.Context, scopeTargetID string) {
	if dbPool == nil {
		return
	}
	scopeTargetID = strings.TrimSpace(scopeTargetID)
	if _, err := uuid.Parse(scopeTargetID); err != nil {
		return
	}
	if ctx == nil {
		ctx = context.Background()
	}

	var targetType string
	if err := dbPool.QueryRow(ctx, `SELECT type FROM scope_targets WHERE id = $1::uuid`, scopeTargetID).Scan(&targetType); err != nil {
		return
	}
	if !strings.EqualFold(strings.TrimSpace(targetType), "URL") {
		return
	}

	// Only mark vector-fed tools as "nothing" once the target has attack vectors or has completed
	// vector consolidation, so brand-new targets don't show all attack lessons as "Nothing to do".
	var hasVectors, hasConsolidatedVectors, hasConsolidatedEndpoints bool
	_ = dbPool.QueryRow(ctx, `
		SELECT
			EXISTS (SELECT 1 FROM attack_vectors WHERE scope_target_id = $1::uuid AND deleted_at IS NULL),
			EXISTS (SELECT 1 FROM workflow_step_marks WHERE scope_target_id = $1::uuid AND step_key = 'url/attack-vectors/consolidate' AND item_hash = '' AND state = 'done'),
			EXISTS (SELECT 1 FROM endpoint_consolidation_runs WHERE scope_target_id = $1::uuid AND LOWER(COALESCE(status, '')) IN ('success', 'completed'))`,
		scopeTargetID).Scan(&hasVectors, &hasConsolidatedVectors, &hasConsolidatedEndpoints)

	baseVectors, err := loadVectorRows(ctx, scopeTargetID)
	if err != nil {
		log.Printf("[PROGRESS] refresh vector eligibility load rows (%s): %v", scopeTargetID, err)
		return
	}
	scope := LoadScanScope(scopeTargetID)
	stampScopeRefusals(scope, baseVectors)

	sectionSettingsCache := map[string]map[string]any{}
	foundCache := map[string]map[string]bool{}

	for _, tool := range VectorTools() {
		stepKey := "url/" + tool.Category + "/" + tool.Key
		if _, known := LookupLessonStep(stepKey); !known {
			continue
		}

		readyForNothing := hasVectors || hasConsolidatedVectors
		if tool.RowSource != nil {
			readyForNothing = hasConsolidatedEndpoints || hasVectors || hasConsolidatedVectors
		}
		if !readyForNothing {
			_, _ = dbPool.Exec(ctx, `
				DELETE FROM workflow_step_marks
				 WHERE scope_target_id = $1::uuid AND step_key = $2 AND item_hash = '' AND state = 'nothing'`,
				scopeTargetID, stepKey)
			continue
		}

		var rows []vectorRow
		if tool.RowSource != nil {
			r, rerr := tool.RowSource(ctx, scopeTargetID)
			if rerr != nil {
				continue
			}
			stampScopeRefusals(scope, r)
			rows = r
		} else {
			rows = baseVectors
		}

		settings := loadVectorSettings(ctx, scopeTargetID, tool.Key)
		overlaySectionSettings(ctx, tool, scopeTargetID, settings)
		secSettings, ok := sectionSettingsCache[tool.Category]
		if !ok {
			secSettings = loadVectorSectionSettings(ctx, scopeTargetID, tool.Category)
			sectionSettingsCache[tool.Category] = secSettings
		}
		fCat := findingCategoryFor(tool)
		alreadyFound, ok := foundCache[fCat]
		if !ok {
			alreadyFound = loadFoundVectorIDs(ctx, scopeTargetID, fCat)
			foundCache[fCat] = alreadyFound
		}
		deselected := LoadVectorDeselections(ctx, scopeTargetID, tool.Key)

		report := BuildVectorEligibilityFor(tool, rows, settings, alreadyFound, secSettings, deselected)
		if report.Eligible == 0 {
			_, _ = dbPool.Exec(ctx, `
				INSERT INTO workflow_step_marks (scope_target_id, step_key, item_hash, item, state, set_by, updated_at)
				VALUES ($1::uuid, $2, '', '', 'nothing', NULL, NOW())
				ON CONFLICT (scope_target_id, step_key, item_hash) DO NOTHING`,
				scopeTargetID, stepKey)
		} else {
			_, _ = dbPool.Exec(ctx, `
				DELETE FROM workflow_step_marks
				 WHERE scope_target_id = $1::uuid AND step_key = $2 AND item_hash = '' AND state = 'nothing'`,
				scopeTargetID, stepKey)
		}
	}
}

// BackfillVectorNothingMarks runs once in the background at server startup for existing URL targets
// that already have attack vectors.
func BackfillVectorNothingMarks(ctx context.Context) {
	if dbPool == nil {
		return
	}
	if ctx == nil {
		ctx = context.Background()
	}
	rows, err := dbPool.Query(ctx, `
		SELECT DISTINCT av.scope_target_id::text
		  FROM attack_vectors av
		  JOIN scope_targets st ON st.id = av.scope_target_id
		 WHERE av.deleted_at IS NULL AND st.type = 'URL'`)
	if err != nil {
		log.Printf("[PROGRESS] backfill vector nothing marks query failed: %v", err)
		return
	}
	var targetIDs []string
	for rows.Next() {
		var id string
		if rows.Scan(&id) == nil && id != "" {
			targetIDs = append(targetIDs, id)
		}
	}
	rows.Close()
	for _, id := range targetIDs {
		if ctx.Err() != nil {
			return
		}
		RefreshVectorNothingMarks(ctx, id)
	}
}
