package utils

import (
	"strings"
	"testing"
	"time"
)

func TestNormalizeRetentionOptionsDefaults(t *testing.T) {
	opts := normalizeRetentionOptions(RetentionOptions{})
	if opts.BlobGracePeriod != time.Hour {
		t.Errorf("BlobGracePeriod = %v, want 1h", opts.BlobGracePeriod)
	}
	if opts.TriageBodyRetentionDays != 30 {
		t.Errorf("TriageBodyRetentionDays = %d, want 30", opts.TriageBodyRetentionDays)
	}
	if opts.ToolOutputRetentionDays != 30 {
		t.Errorf("ToolOutputRetentionDays = %d, want 30", opts.ToolOutputRetentionDays)
	}
	if opts.ValidationQueueRetentionDays != 1 {
		t.Errorf("ValidationQueueRetentionDays = %d, want 1", opts.ValidationQueueRetentionDays)
	}
}

func TestOrphanCrawlBlobsSQLGuardsBothReferencePathsAndGracePeriod(t *testing.T) {
	for _, dryRun := range []bool{false, true} {
		q := buildOrphanCrawlBlobsSQL(dryRun)
		if !strings.Contains(q, "c.response_body_sha256 = b.sha256") {
			t.Errorf("dryRun=%v: SQL must check response_body_sha256", dryRun)
		}
		if !strings.Contains(q, "storage_originals") || !strings.Contains(q, "jsonb_each_text") {
			t.Errorf("dryRun=%v: SQL must check storage_originals JSONB digest values", dryRun)
		}
		if !strings.Contains(q, "b.first_seen_at < NOW()") {
			t.Errorf("dryRun=%v: SQL must guard newly written blobs with first_seen_at grace period", dryRun)
		}
		if dryRun && !strings.HasPrefix(strings.TrimSpace(q), "SELECT COUNT(*)") {
			t.Errorf("dryRun=true must SELECT COUNT(*), got %q", q)
		}
		if !dryRun && !strings.HasPrefix(strings.TrimSpace(q), "DELETE FROM manual_crawl_body_blobs") {
			t.Errorf("dryRun=false must DELETE, got %q", q)
		}
	}
}

func TestValidationQueuePruneSQLOnlyTargetsTerminalScans(t *testing.T) {
	q := buildValidationQueuePruneSQL(false)
	if !strings.Contains(q, "s.status NOT IN ('pending', 'running')") {
		t.Errorf("queue prune must never delete rows for active scans: %s", q)
	}
}

func TestToolOutputPruneSQLAcceptsAllRegisteredTablesAndRejectsUnsafeNames(t *testing.T) {
	for _, key := range DiscoveryToolOutputKeys() {
		tbl := discoveryToolOutputSources[key].Table
		q, err := buildToolOutputPruneSQL(tbl, false)
		if err != nil {
			t.Fatalf("unexpected error for registered table %q: %v", tbl, err)
		}
		if !strings.Contains(q, `"`+tbl+`"`) || !strings.Contains(q, "status NOT IN ('pending', 'running')") {
			t.Errorf("unexpected prune SQL for %q: %s", tbl, q)
		}
	}
	if _, err := buildToolOutputPruneSQL("amass_scans; DROP TABLE scope_targets", false); err == nil {
		t.Error("expected unsafe table name to be rejected")
	}
}
