package utils

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestNeutralizeCSVFormula(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"", ""},
		{"https://example.com/api", "https://example.com/api"},
		{"200 OK", "200 OK"},
		{"=CMD|' /C calc'!A0", "'=CMD|' /C calc'!A0"},
		{"+2+5+cmd|' /C calc'!A0", "'+2+5+cmd|' /C calc'!A0"},
		{"-2+3+cmd|' /C calc'!A0", "'-2+3+cmd|' /C calc'!A0"},
		{"@SUM(1+1)*cmd|' /C calc'!A0", "'@SUM(1+1)*cmd|' /C calc'!A0"},
		{"\t=1+1", "'\t=1+1"},
		{"\r=1+1", "'\r=1+1"},
		{"  =HYPERLINK(\"http://evil\")", "'  =HYPERLINK(\"http://evil\")"},
		{"   +1+1", "'   +1+1"},
	}
	for _, tc := range cases {
		if got := neutralizeCSVFormula(tc.in); got != tc.want {
			t.Errorf("neutralizeCSVFormula(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestCSVCellPreservesNumbersAndNeutralizesStrings(t *testing.T) {
	if got := csvCell(nil); got != "" {
		t.Errorf("csvCell(nil) = %q, want empty", got)
	}
	if got := csvCell(json.Number("-42")); got != "-42" {
		t.Errorf("csvCell(json.Number(-42)) = %q, want -42", got)
	}
	if got := csvCell(json.Number("200")); got != "200" {
		t.Errorf("csvCell(json.Number(200)) = %q, want 200", got)
	}
	if got := csvCell(true); got != "true" {
		t.Errorf("csvCell(true) = %q, want true", got)
	}
	if got := csvCell("=1+1"); got != "'=1+1" {
		t.Errorf("csvCell(=1+1) = %q, want '=1+1", got)
	}
	if got := csvCell(map[string]string{"a": "b"}); got != `{"a":"b"}` {
		t.Errorf("csvCell(map) = %q, want {\"a\":\"b\"}", got)
	}
}

func TestShouldRedactSecretsDefaultsTrue(t *testing.T) {
	if !shouldRedactSecrets(nil) {
		t.Error("expected nil redact_secrets flag to default to true")
	}
	yes := true
	no := false
	if !shouldRedactSecrets(&yes) {
		t.Error("expected &true to return true")
	}
	if shouldRedactSecrets(&no) {
		t.Error("expected &false to return false")
	}
}

func redactRow(t *testing.T, table string, raw json.RawMessage) json.RawMessage {
	t.Helper()
	r, err := newExportRedactor(nil)
	if err != nil {
		t.Fatal(err)
	}
	out, err := r.row(table, raw)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestRedactRowForExportScrubsCredentialsAndPreservesBlobs(t *testing.T) {
	jwt := "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abc123def456ghi789"

	// 1. session_tokens: token_value replaced, id preserved
	stRow := json.RawMessage(`{"id":"tok-1","label":"admin","token_value":"` + jwt + `","last_validation_evidence":{"authorization":"Bearer supersecrettoken12345"}}`)
	gotST := string(redactRow(t, "session_tokens", stRow))
	if strings.Contains(gotST, jwt) || strings.Contains(gotST, "supersecrettoken12345") {
		t.Errorf("session_tokens leaked secret: %s", gotST)
	}
	if !strings.Contains(gotST, `"tok-1"`) || !strings.Contains(gotST, redactedMarkPrefix) {
		t.Errorf("session_tokens did not preserve id or insert placeholder: %s", gotST)
	}

	// 2. session_keepers: password cleared, username & nested login_config password scrubbed
	skRow := json.RawMessage(`{"id":"sk-1","login_username":"alice","login_password_enc":"enc-secret-blob","login_config":{"password":"hunter2","url":"https://app.test/login"}}`)
	gotSK := string(redactRow(t, "session_keepers", skRow))
	if strings.Contains(gotSK, "enc-secret-blob") || strings.Contains(gotSK, "hunter2") || strings.Contains(gotSK, "alice") {
		t.Errorf("session_keepers leaked credential: %s", gotSK)
	}
	if !strings.Contains(gotSK, "https://app.test/login") {
		t.Errorf("session_keepers lost non-secret login url: %s", gotSK)
	}

	// 3. scope_target_engagement_config: custom_header_value scrubbed
	ecRow := json.RawMessage(`{"scope_target_id":"st-1","custom_header_name":"X-Bug-Bounty","custom_header_value":"bb-secret-999"}`)
	gotEC := string(redactRow(t, "scope_target_engagement_config", ecRow))
	if strings.Contains(gotEC, "bb-secret-999") {
		t.Errorf("engagement config leaked custom_header_value: %s", gotEC)
	}

	// 4. triage_slots: only credential slots redacted
	tsCred := json.RawMessage(`{"id":"s1","is_credential":true,"observed_value":"sess_abc123"}`)
	tsNorm := json.RawMessage(`{"id":"s2","is_credential":false,"observed_value":"page=2"}`)
	if strings.Contains(string(redactRow(t, "triage_slots", tsCred)), "sess_abc123") {
		t.Error("credential triage slot was not redacted")
	}
	if !strings.Contains(string(redactRow(t, "triage_slots", tsNorm)), "page=2") {
		t.Error("non-credential triage slot was over-redacted")
	}

	// 5. manual_crawl_captures & scan CLI commands
	mcRow := json.RawMessage(`{"id":"c1","raw_request":"GET /me HTTP/1.1\r\nHost: t.test\r\nAuthorization: Bearer ` + jwt + `\r\nCookie: sid=deadbeef\r\n\r\n"}`)
	gotMC := string(redactRow(t, "manual_crawl_captures", mcRow))
	if strings.Contains(gotMC, jwt) || strings.Contains(gotMC, "deadbeef") {
		t.Errorf("manual_crawl_captures leaked auth header/cookie: %s", gotMC)
	}

	scanRow := json.RawMessage(`{"scan_id":"sc1","command":"ffuf -u https://t.test/FUZZ -H \"Authorization: Bearer ` + jwt + `\" -mc 200"}`)
	gotScan := string(redactRow(t, "ffuf_url_scans", scanRow))
	if strings.Contains(gotScan, jwt) {
		t.Errorf("scan command leaked Bearer JWT: %s", gotScan)
	}

	// 6. Stored images and screenshots stay byte-identical
	blobRow := json.RawMessage(`{"sha256":"abcd","mime_type":"image/png","content":"\\x89504e47"}`)
	if got := string(redactRow(t, "manual_crawl_body_blobs", blobRow)); got != string(blobRow) {
		t.Errorf("manual_crawl_body_blobs was mutated: %s", got)
	}
	shotRow := json.RawMessage(`{"target_url_id":"u1","data":"\\x89504e47"}`)
	if got := string(redactRow(t, "target_url_screenshots", shotRow)); got != string(shotRow) {
		t.Errorf("target_url_screenshots was mutated: %s", got)
	}
}
