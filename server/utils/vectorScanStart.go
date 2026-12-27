package utils

import (
	"context"
	"errors"
	"fmt"
	"net/http"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// VectorScanRefusal is a start that was turned down, with the answer the caller should get.
type VectorScanRefusal struct {
	Status  int
	Code    string
	Message string
	// ScanID is the run that is already going, when that is why.
	ScanID string
}

func (r *VectorScanRefusal) Error() string { return r.Message }

// createVectorScan stores a new running scan, or refuses it.
//
// Two runs of one tool on one target send the same traffic twice and their results overwrite each
// other on the card. The unique index on running scans decides which start wins, because two starts
// can arrive in the same millisecond. Different tools still run side by side.
func createVectorScan(ctx context.Context, scopeTargetID string, tool VectorTool,
	report VectorEligibilityReport, settings map[string]any) (string, error) {

	if report.Eligible == 0 {
		return "", &VectorScanRefusal{Status: http.StatusBadRequest, Code: "nothing_to_test",
			Message: report.NothingToTest}
	}
	for try := 0; try < 3; try++ {
		scanID := uuid.New().String()
		created, err := dbPool.Exec(ctx, `
			INSERT INTO vector_scans (id, scope_target_id, category, tool, status, total_vectors,
			                          eligible_vectors, skipped_reasons, settings_snapshot, created_at)
			VALUES ($1, $2, $3, $4, 'running', $5, $6, $7, $8, NOW())
			ON CONFLICT (scope_target_id, tool) WHERE status = 'running' DO NOTHING`,
			scanID, scopeTargetID, tool.Category, tool.Key, report.Total, report.Eligible,
			mustJSON(report.SkippedByPoint), mustJSON(settings))
		if err != nil {
			return "", err
		}
		if created.RowsAffected() == 1 {
			return scanID, nil
		}

		var running string
		var stopping bool
		err = dbPool.QueryRow(ctx, `
			SELECT id::text, cancel_requested FROM vector_scans
			WHERE scope_target_id = $1 AND tool = $2 AND status = 'running'`,
			scopeTargetID, tool.Key).Scan(&running, &stopping)
		if errors.Is(err, pgx.ErrNoRows) {
			continue // it ended between the two statements, so the place is free again
		}
		if err != nil {
			return "", err
		}
		message := tool.Name + " is already running on this target. Wait for it to finish or cancel it first."
		if stopping {
			message = "The last " + tool.Name + " run on this target is still stopping. Try again in a moment."
		}
		return "", &VectorScanRefusal{Status: http.StatusConflict, Code: "scan_running",
			Message: message, ScanID: running}
	}
	return "", fmt.Errorf("could not start %s: other runs of it kept starting and ending. Try again", tool.Name)
}
