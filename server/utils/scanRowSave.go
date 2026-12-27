package utils

import (
	"context"
	"errors"
	"fmt"
	"log"
	"regexp"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// What a scan does while the database is away. A tool can work for hours, so its result is not thrown
// away because the database restarts at the moment it ends.

// Variables only so a test does not have to wait them out.
var (
	databaseRetryEvery = 3 * time.Second
	// scanSavePatience is how long a finished scan holds its result until the database is back.
	scanSavePatience = 30 * time.Minute
	// abandonedGrace is how long a row may read as live after its runner ended. Some runs are handed
	// from one runner to the next.
	abandonedGrace = 5 * time.Second
	// abandonedAfter is how long an Auto scan step waits for a row that no runner works on.
	abandonedAfter = 30 * time.Second
)

// liveScanStatusSQL is every status that means a scan is still waiting or working.
const liveScanStatusSQL = `'pending', 'queued', 'starting', 'running', 'processing', 'discovering_ips', 'port_scanning'`

const abandonedScanText = "The scan ended, but its result was not saved. The database may not have answered at that moment. Run the scan again."

// untilDatabaseAnswers runs query again for as long as the database gives no answer, and returns its
// last error. It gives up when ctx ends or after patience; a patience of 0 has no end.
func untilDatabaseAnswers(ctx context.Context, patience time.Duration, query func() error) error {
	started := time.Now()
	err := query()
	for waiting := false; DatabaseUnavailable(err) && ctx.Err() == nil; err = query() {
		if patience > 0 && time.Since(started) >= patience {
			break
		}
		if !waiting {
			log.Printf("[WARN] The database is not answering, trying again every %s: %v", databaseRetryEvery, err)
			waiting = true
		}
		if sleepCtx(ctx, databaseRetryEvery) != nil {
			break
		}
	}
	return err
}

// SaveScanRow writes how a scan ended, and waits for the database when it is away.
func SaveScanRow(query string, args ...interface{}) (tag pgconn.CommandTag, err error) {
	err = untilDatabaseAnswers(context.Background(), scanSavePatience, func() (err error) {
		tag, err = dbPool.Exec(context.Background(), query, args...)
		return err
	})
	return tag, err
}

// readRunValue reads one value of a run between two steps. A run waits here while the database is away,
// because nothing the next step finds could be saved.
func readRunValue(ctx context.Context, query, runID string, value interface{}) error {
	return untilDatabaseAnswers(ctx, scanSavePatience, func() error {
		return dbPool.QueryRow(ctx, query, runID).Scan(value)
	})
}

// rowChecks counts the checks that still use the database, so that a test can wait before it closes it.
var rowChecks atomic.Int64

func startRowCheck(kindKey, runID string) {
	rowChecks.Add(1)
	go func() {
		defer rowChecks.Add(-1)
		closeRowLeftOpen(kindKey, runID)
	}()
}

// WaitForRowChecks waits until the rows of all ended scans are checked, and reports whether they are.
func WaitForRowChecks(limit time.Duration) bool {
	for deadline := time.Now().Add(limit); rowChecks.Load() > 0; time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			return false
		}
	}
	return true
}

// closeRowLeftOpen runs after the last runner of a run ended. A row that still reads as live then would
// stay so until the api restarts, and an Auto scan would wait for it, so it is closed with a reason.
func closeRowLeftOpen(kindKey, runID string) {
	kind, ok := ScanKindByKey(kindKey)
	if !ok || dbPool == nil {
		return
	}
	if err := storeFailureReason(context.Background(), kind, runID); err != nil {
		log.Printf("[WARN] Could not store why %s scan %s failed: %v", kind.Key, runID, err)
	}
	time.Sleep(abandonedGrace)
	err := untilDatabaseAnswers(context.Background(), 0, func() error {
		return closeAbandonedScanRow(context.Background(), kind, runID)
	})
	if err != nil {
		log.Printf("[WARN] Could not check how %s scan %s ended: %v", kind.Key, runID, err)
	}
}

// A Go tool that crashes says why first and prints pages of its memory after that.
var reToolCrash = regexp.MustCompile(`(?m)^(?:fatal error|panic|runtime): .+$`)

func failureReason(output string) string {
	if crash := reToolCrash.FindString(output); crash != "" {
		output = crash
	}
	return RedactCommandSecrets(shortReason(output))
}

// storeFailureReason fills the error of a failed run from what its tool printed. Many runners store only that
// output, and then the card, the history and an assistant could say no more than "failed".
func storeFailureReason(ctx context.Context, kind ScanKind, runID string) error {
	if kind.MemoryOnly || kind.Aggregate || kind.Table == "" {
		return nil
	}
	if _, err := uuid.Parse(runID); err != nil {
		return nil
	}
	// Through JSON, because not every run table has the column. The reason is at one of the two ends.
	where := fmt.Sprintf(`WHERE t.%s = $1::uuid AND t.%s IN ('error', 'failed') AND COALESCE(t.%s, '') = ''`,
		kind.idCol(), kind.statusCol(), kind.errorCol())
	var output string
	err := dbPool.QueryRow(ctx, fmt.Sprintf(`
		SELECT CASE WHEN LENGTH(o.text) > 16000 THEN LEFT(o.text, 8000) || E'\n' || RIGHT(o.text, 8000) ELSE o.text END
		FROM (SELECT COALESCE(to_jsonb(t)->>'stderr', '') AS text FROM %s t %s) o`, kind.Table, where), runID).Scan(&output)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	reason := failureReason(output)
	if err != nil || reason == "" {
		return err
	}
	_, err = dbPool.Exec(ctx, fmt.Sprintf(`UPDATE %s t SET %s = $2 %s`, kind.Table, kind.errorCol(), where), runID, reason)
	return err
}

// closeAbandonedScanRow marks a run as failed when its row reads as live and no runner works on it.
func closeAbandonedScanRow(ctx context.Context, kind ScanKind, runID string) error {
	if dbPool == nil || kind.MemoryOnly || kind.Aggregate || kind.Table == "" || ScanRunAlive(runID) {
		return nil
	}
	if _, err := uuid.Parse(runID); err != nil {
		return nil
	}
	tag, err := dbPool.Exec(ctx, fmt.Sprintf(`
		UPDATE %s t SET %s = CASE WHEN %s THEN 'cancelled' ELSE 'error' END, %s = $2
		WHERE t.%s = $1::uuid AND t.%s IN (%s)`,
		kind.Table, kind.statusCol(), kind.cancelRequestedSQL(), kind.errorCol(),
		kind.idCol(), kind.statusCol(), liveScanStatusSQL), runID, abandonedScanText)
	if err == nil && tag.RowsAffected() > 0 {
		log.Printf("[WARN] %s scan %s ended without saving its result; the row is closed", kind.Key, runID)
	}
	return err
}
