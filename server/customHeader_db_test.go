package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestCustomHeaderIsCheckedOnSave(t *testing.T) {
	for header, ok := range map[string]bool{
		"":                                true,
		"X-Bug-Bounty: researcher":        true,
		"X-Bug-Bounty:researcher":         true,
		"X-Link: https://example.com/a:b": true,
		"Authorization: Bearer abc":       true,
		"X-Name: Zoë\tK":                  true,
		"no colon":                        false,
		"X-Empty:":                        false,
		"X-Empty:   ":                     false,
		": value":                         false,
		"X Space: value":                  false,
		"X-Name : value":                  false,
		"X-A: 1\r\nX-B: 2":                false,
		"X-A: 1\nX-B: 2":                  false,
		"X-A: 1\x00":                      false,
	} {
		if validCustomHeader(header) != ok {
			t.Errorf("%q: want %v", header, ok)
		}
	}

	ctx := openToolScanTestDB(t)
	stored := func() (header string, limit int) {
		t.Helper()
		if err := dbPool.QueryRow(ctx, `SELECT COALESCE(custom_header, ''), amass_rate_limit FROM user_settings LIMIT 1`).Scan(&header, &limit); err != nil {
			t.Fatal(err)
		}
		return
	}
	before, limitBefore := stored()
	t.Cleanup(func() {
		_, _ = dbPool.Exec(ctx, `UPDATE user_settings SET custom_header = $1, amass_rate_limit = $2`, before, limitBefore)
	})
	save := func(body string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		updateUserSettings(rec, httptest.NewRequest(http.MethodPost, "/user/settings", strings.NewReader(body)))
		return rec
	}
	if rec := save(`{"custom_header":"X-A: 1\r\nX-B: 2","amass_rate_limit":77}`); rec.Code != 400 || !strings.Contains(rec.Body.String(), "a name, a colon and a value") {
		t.Fatalf("a header with a line break was saved: %d %s", rec.Code, rec.Body)
	}
	if _, limit := stored(); limit == 77 {
		t.Fatal("a refused save changed other settings")
	}
	if rec := save(`{"custom_header":" X-Bug-Bounty: me\r\n","amass_rate_limit":11}`); rec.Code != 200 {
		t.Fatalf("save: %d %s", rec.Code, rec.Body)
	}
	if header, _ := stored(); header != "X-Bug-Bounty: me" {
		t.Fatalf("stored %q", header)
	}
	// A bad value from before this check must not block the other settings.
	if _, err := dbPool.Exec(ctx, `UPDATE user_settings SET custom_header = 'old bad value'`); err != nil {
		t.Fatal(err)
	}
	if rec := save(`{"custom_header":"old bad value","amass_rate_limit":12}`); rec.Code != 200 {
		t.Fatalf("an old value blocks saving: %d %s", rec.Code, rec.Body)
	}
}
