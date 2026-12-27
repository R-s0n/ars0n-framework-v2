package utils

import (
	"context"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/google/uuid"
)

// Everything here checks a result that used to go wrong, or take minutes, on a target with a lot of data.

func largeDataTarget(t *testing.T, ctx context.Context, targetType, value string) string {
	t.Helper()
	id := uuid.New().String()
	companyMustExec(t, ctx, `INSERT INTO scope_targets (id, type, mode, scope_target, active) VALUES ($1, $2, 'Passive', $3, FALSE)`,
		id, targetType, value)
	t.Cleanup(func() {
		if _, err := dbPool.Exec(context.Background(), `DELETE FROM scope_targets WHERE id = $1`, id); err != nil {
			t.Errorf("could not clean up scope target %s: %v", id, err)
		}
	})
	return id
}

func TestLongTitleIsCutAtALetter(t *testing.T) {
	title := extractTitle("<title>" + strings.Repeat("Ελληνικό κατάστημα ", 20) + "</title>")
	if !utf8.ValidString(title) || len(title) > 255 || len(title) < 250 {
		t.Errorf("title is %d bytes, valid %v: %q", len(title), utf8.ValidString(title), title)
	}
}

// A target typed with a capital letter found nothing, and a name that only ends in the same letters was
// taken for a subdomain.
func TestConsolidateSubdomainsComparesWholeLabelsWithoutCase(t *testing.T) {
	ctx := companyTestDB(t)
	target := largeDataTarget(t, ctx, "Wildcard", "*.Box.fwlab.test")
	companyMustExec(t, ctx, `INSERT INTO gospider_scans (scan_id, domain, status, result, scope_target_id)
		VALUES (gen_random_uuid(), 'box.fwlab.test', 'success', $2, $1)`,
		target, "app.box.fwlab.test\nAPI.Box.fwlab.test\ndropbox.fwlab.test\nbox.fwlab.test\napi.box.fwlab.test")
	got, err := ConsolidateSubdomains(target)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"api.box.fwlab.test", "app.box.fwlab.test", "box.fwlab.test"}
	assertStrings(t, got, want, "consolidated subdomains")
	assertStrings(t, companyColumn(t, ctx, `SELECT subdomain FROM consolidated_subdomains WHERE scope_target_id = $1 ORDER BY 1`, target),
		want, "stored subdomains")
}

func TestImportedWildcardIsLowercasedUnlessTheNameIsTaken(t *testing.T) {
	ctx := companyTestDB(t)
	free := largeDataTarget(t, ctx, "Wildcard", "*.Free-"+uuid.New().String()[:8]+".Test")
	name := uuid.New().String()[:8] + ".test"
	taken := largeDataTarget(t, ctx, "Wildcard", "*.Taken-"+name)
	largeDataTarget(t, ctx, "Wildcard", "*.taken-"+name)
	tx, err := dbPool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	if err := lowercaseWildcardTargets(ctx, tx); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	read := func(id string) string {
		return companyColumn(t, ctx, `SELECT scope_target FROM scope_targets WHERE id = $1`, id)[0]
	}
	if got := read(free); got != strings.ToLower(got) {
		t.Errorf("free name stayed %q", got)
	}
	if got := read(taken); got != "*.Taken-"+name {
		t.Errorf("a name that another target has was given away: %q", got)
	}
}
