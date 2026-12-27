package utils

import (
	"context"
	"fmt"
	"log"
	"sync"
	"time"
)

// LeftoverRun is a scan the last api process was running when it ended.
type LeftoverRun struct {
	kind  ScanKind
	runID string
}

const (
	leftoverStopWait     = 20 * time.Second // how long the start of the api waits for the stops
	leftoverStopParallel = 8
	leftoverStopTries    = 3
)

var (
	leftoverStopPause = 3 * time.Second
	// stopLeftoverRun is a variable so tests can run without Docker.
	stopLeftoverRun = func(ctx context.Context, kind ScanKind, runID string) (int, error) {
		return stopKindTaggedOnce(ctx, kind, runID)
	}
)

// LeftoverRuns lists the unfinished scans that run a tool in a container. Call it at startup, before
// their rows are marked interrupted.
func LeftoverRuns(ctx context.Context) []LeftoverRun {
	var out []LeftoverRun
	for _, kind := range ScanKinds() {
		// A vector scan's container depends on the tool of the row.
		vector := kind.Table == "vector_scans"
		if kind.MemoryOnly || kind.Aggregate || kind.Table == "" || (len(kind.Containers) == 0 && !kind.UsesImage && !vector) {
			continue
		}
		tool := "''"
		if vector {
			tool = "tool"
		}
		rows, err := dbPool.Query(ctx, fmt.Sprintf(
			`SELECT %s::text, %s FROM %s WHERE %s IN ('pending', 'queued', 'starting', 'running', 'processing', 'cancelling', 'discovering_ips', 'port_scanning')`,
			kind.idCol(), tool, kind.Table, kind.statusCol()))
		if err != nil {
			log.Printf("[WARN] Failed to list unfinished %s scans on startup: %v", kind.Key, err)
			continue
		}
		for rows.Next() {
			run := LeftoverRun{kind: kind}
			var toolKey string
			if err := rows.Scan(&run.runID, &toolKey); err != nil {
				log.Printf("[WARN] Failed to read an unfinished %s scan on startup: %v", kind.Key, err)
				continue
			}
			if vector {
				vt, ok := VectorToolByKey(toolKey)
				if !ok || vt.Container == "" {
					continue
				}
				run.kind.Containers = []string{vt.Container}
			}
			out = append(out, run)
		}
		if err := rows.Err(); err != nil {
			log.Printf("[WARN] Failed to list unfinished %s scans on startup: %v", kind.Key, err)
		}
		rows.Close()
	}
	return out
}

// StopLeftoverRuns stops the tools those scans started. They run in their own containers, so the end
// of the api does not end them, and they would go on sending traffic that no scan row shows. It waits
// a short while, so a resumed Auto scan does not run beside the old tools, and goes on in the
// background when Docker is slow.
func StopLeftoverRuns(runs []LeftoverRun) {
	if len(runs) == 0 {
		return
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		var wg sync.WaitGroup
		slots := make(chan struct{}, leftoverStopParallel)
		for _, run := range runs {
			wg.Add(1)
			slots <- struct{}{}
			go func(run LeftoverRun) {
				defer wg.Done()
				defer func() { <-slots }()
				run.stop()
			}(run)
		}
		wg.Wait()
	}()
	select {
	case <-done:
	case <-time.After(leftoverStopWait):
		log.Printf("[WARN] Still stopping tools left by the last api process; going on in the background")
	}
}

func (run LeftoverRun) stop() {
	for try := 1; ; try++ {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		n, err := stopLeftoverRun(ctx, run.kind, run.runID)
		cancel()
		if n > 0 {
			log.Printf("[INFO] Stopped %d process(es) of %s scan %s left by the last api process", n, run.kind.Key, run.runID)
		}
		if err == nil {
			return
		}
		if try == leftoverStopTries {
			log.Printf("[WARN] Could not check for tools left by %s scan %s: %v", run.kind.Key, run.runID, err)
			return
		}
		time.Sleep(leftoverStopPause)
	}
}
