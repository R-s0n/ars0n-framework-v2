package main

import (
	"context"
	"net/http"
	"reflect"
	"strings"
	"testing"

	"github.com/google/uuid"
)

// A host added from the crawl results is a target like one added by hand: it has an owner, and one the
// caller cannot see is neither shown nor counted as a duplicate.
func TestCrawlHostsBecomeTargetsOfTheCaller(t *testing.T) {
	w := newWildcardWorkflowTest(t)
	other := newWildcardWorkflowTest(t).user.ID
	exec := func(query string, args ...interface{}) {
		t.Helper()
		if _, err := dbPool.Exec(w.ctx, query, args...); err != nil {
			t.Fatalf("%s: %v", query, err)
		}
	}
	base := uuid.New().String() + ".test"
	source := insertLifecycleTarget(t, w.ctx, "URL", "restricted", w.user.ID)
	exec(`UPDATE scope_targets SET scope_target = $2 WHERE id = $1`, source, "https://"+base)
	exec(`INSERT INTO scope_target_members (scope_target_id, user_id, access_role) VALUES ($1, $2, 'viewer')`, source, other)
	t.Cleanup(func() {
		_, _ = dbPool.Exec(context.Background(), `DELETE FROM scope_targets WHERE scope_target LIKE '%' || $1 || '%'`, base)
	})

	hidden, listed, fresh := "hidden."+base, "listed."+base, "fresh."+base
	for _, host := range []string{hidden, listed, fresh} {
		exec(`INSERT INTO scope_target_scope_hosts (scope_target_id, host, in_scope, source) VALUES ($1, $2, TRUE, 'manual_crawl')`, source, host)
	}
	stranger := newWildcardWorkflowTest(t).user.ID
	hiddenID := insertLifecycleTarget(t, w.ctx, "URL", "restricted", stranger)
	exec(`UPDATE scope_targets SET scope_target = $2 WHERE id = $1`, hiddenID, "https://"+hidden)
	listedID := insertLifecycleTarget(t, w.ctx, "URL", "workspace", stranger)
	exec(`UPDATE scope_targets SET scope_target = $2 WHERE id = $1`, listedID, "https://"+listed)

	var shown struct {
		Hosts []struct {
			Host   string `json:"host"`
			Target string `json:"existing_target_id"`
		} `json:"hosts"`
	}
	if code, text := w.call(http.MethodGet, "/manual-crawl/hosts/"+source, "", &shown); code != http.StatusOK {
		t.Fatalf("hosts answered %d %s", code, text)
	}
	targetOf := map[string]string{}
	for _, h := range shown.Hosts {
		targetOf[h.Host] = h.Target
	}
	if want := map[string]string{hidden: "", listed: listedID, fresh: ""}; !reflect.DeepEqual(targetOf, want) {
		t.Errorf("hosts with a target: %v, want %v", targetOf, want)
	}

	type answer struct {
		Created []string          `json:"created"`
		Skipped []string          `json:"skipped"`
		Failed  map[string]string `json:"failed"`
	}
	promote := func(hosts ...string) (got answer) {
		t.Helper()
		body := `{"hosts":["` + strings.Join(hosts, `","`) + `"]}`
		if code, text := w.call(http.MethodPost, "/manual-crawl/hosts/"+source+"/promote", body, &got); code != http.StatusOK {
			t.Fatalf("promote answered %d %s", code, text)
		}
		return got
	}
	got := promote(hidden, listed, fresh, "not a host."+base)
	if want := []string{"https://" + hidden, "https://" + fresh}; !reflect.DeepEqual(got.Created, want) {
		t.Errorf("created %v, want %v", got.Created, want)
	}
	if !reflect.DeepEqual(got.Skipped, []string{listed}) || len(got.Failed) != 1 {
		t.Errorf("skipped %v, failed %v; want the listed host skipped and the invalid one failed", got.Skipped, got.Failed)
	}
	if got := promote(hidden, fresh); len(got.Created) != 0 || !reflect.DeepEqual(got.Skipped, []string{hidden, fresh}) {
		t.Errorf("a second time: created %v, skipped %v; want both skipped", got.Created, got.Skipped)
	}

	var createdBy, visibility, ownRole, memberRole string
	if err := dbPool.QueryRow(w.ctx, `
		SELECT COALESCE(st.created_by::text, ''), st.visibility,
		       COALESCE((SELECT access_role FROM scope_target_members WHERE scope_target_id = st.id AND user_id = $2), ''),
		       COALESCE((SELECT access_role FROM scope_target_members WHERE scope_target_id = st.id AND user_id = $3), '')
		  FROM scope_targets st WHERE st.scope_target = $1`, "https://"+fresh, w.user.ID, other).
		Scan(&createdBy, &visibility, &ownRole, &memberRole); err != nil {
		t.Fatal(err)
	}
	if createdBy != w.user.ID || ownRole != "owner" {
		t.Errorf("created by %q with role %q, want the caller as owner", createdBy, ownRole)
	}
	if visibility != "restricted" || memberRole != "viewer" {
		t.Errorf("visibility %q, the member's role %q; want both as on the source target", visibility, memberRole)
	}
}
