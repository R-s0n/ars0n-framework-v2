package utils

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"

	"github.com/google/uuid"
)

func TestLeftoverRunsAreStoppedInTheirContainers(t *testing.T) {
	ctx := wildcardTestDB(t)
	targetID := wildcardTestTarget(t, ctx, "Wildcard", "*."+uuid.NewString()+".invalid", "workspace", nil)
	add := func(query string) string {
		id := uuid.NewString()
		if _, err := dbPool.Exec(ctx, query, id, targetID); err != nil {
			t.Fatalf("%s: %v", query, err)
		}
		return id
	}
	crawl := add(`INSERT INTO gospider_scans (scan_id, domain, status, scope_target_id) VALUES ($1, 'x.invalid', 'pending', $2)`)
	metadata := add(`INSERT INTO metadata_scans (scan_id, domain, status, scope_target_id) VALUES ($1, 'x.invalid', 'running', $2)`)
	vector := add(`INSERT INTO vector_scans (id, scope_target_id, tool, status) VALUES ($1, $2, 'dalfox', 'running')`)
	finished := add(`INSERT INTO gospider_scans (scan_id, domain, status, scope_target_id) VALUES ($1, 'x.invalid', 'success', $2)`)

	var mine []LeftoverRun
	for _, run := range LeftoverRuns(ctx) {
		switch run.runID {
		case crawl, metadata, vector, finished:
			mine = append(mine, run)
		}
	}

	stop, pause := stopLeftoverRun, leftoverStopPause
	t.Cleanup(func() { stopLeftoverRun, leftoverStopPause = stop, pause })
	leftoverStopPause = 0
	var mu sync.Mutex
	stopped, tries := map[string]string{}, map[string]int{}
	stopLeftoverRun = func(_ context.Context, kind ScanKind, runID string) (int, error) {
		mu.Lock()
		defer mu.Unlock()
		tries[runID]++
		// Docker may not answer yet when the api starts.
		if runID == crawl && tries[runID] == 1 {
			return 0, errors.New("docker is not ready")
		}
		stopped[runID] = strings.Join(kind.Containers, " ")
		return 1, nil
	}
	StopLeftoverRuns(mine)

	dalfox, _ := VectorToolByKey("dalfox")
	if len(stopped) != 3 || !strings.Contains(stopped[crawl], "gospider") || !strings.Contains(stopped[metadata], "katana") ||
		dalfox.Container == "" || stopped[vector] != dalfox.Container {
		t.Errorf("stopped = %v", stopped)
	}
	if tries[crawl] != 2 {
		t.Errorf("a stop that failed was tried %d times, want 2", tries[crawl])
	}
}
