package utils

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/google/uuid"
)

// The Company scan promised screenshots and certificates on its card and did neither.
func TestCompanyMetadataTakesScreenshotsAndReadsCertificates(t *testing.T) {
	ctx := wildcardTestDB(t)
	useFakeDocker(t, "", 0)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("<title>Lab</title>"))
	}))
	t.Cleanup(srv.Close)
	address := strings.TrimPrefix(srv.URL, "https://")

	run := func(replies ...dockerReply) (target, status, reason, log string) {
		target = companyTestTarget(t, ctx)
		portScan, scan := uuid.New().String(), uuid.New().String()
		companyMustExec(t, ctx, `INSERT INTO ip_port_scans (scan_id, scope_target_id, status) VALUES ($1, $2, 'success')`, portScan, target)
		companyMustExec(t, ctx, `INSERT INTO live_web_servers (scan_id, ip_address, port, protocol, url) VALUES ($1, '127.0.0.1', 443, 'https', $2)`, portScan, srv.URL)
		companyMustExec(t, ctx, `INSERT INTO company_metadata_scans (scan_id, scope_target_id, ip_port_scan_id, status) VALUES ($1, $2, $3, 'pending')`, scan, target, portScan)
		answerDocker(t, append(replies,
			dockerReply{When: "ls -1", Out: screenshotFileName(srv.URL) + "\n"},
			dockerReply{When: "cat /app/screenshots/", Out: "image"},
			dockerReply{When: "cat /tmp/meta-ssl-out-", Out: `{"template-id":"self-signed-ssl","matched-at":"` + address + `"}` + "\n"},
			dockerReply{When: "cat /tmp/meta-ffuf-", Out: `{"results":[]}`},
		)...)
		log = dockerCommands(t, func() { ExecuteAndParseCompanyMetaDataScan(scan, target, portScan) })
		if err := dbPool.QueryRow(ctx, `SELECT status, COALESCE(error_message, '') FROM company_metadata_scans WHERE scan_id = $1`, scan).Scan(&status, &reason); err != nil {
			t.Fatal(err)
		}
		return target, status, reason, log
	}
	stored := func(target string) (title string, shot, selfSigned bool) {
		if err := dbPool.QueryRow(ctx, `SELECT COALESCE(title, ''), has_self_signed_ssl,
				EXISTS (SELECT 1 FROM target_url_screenshots s WHERE s.target_url_id = target_urls.id)
			FROM target_urls WHERE scope_target_id = $1`, target).Scan(&title, &selfSigned, &shot); err != nil {
			t.Fatal(err)
		}
		return title, shot, selfSigned
	}

	target, status, reason, log := run()
	if status != "success" || reason != "" {
		t.Errorf("the scan ended as %s %q", status, reason)
	}
	if title, shot, selfSigned := stored(target); title != "Lab" || !shot || !selfSigned {
		t.Errorf("stored title %q, screenshot %v, self-signed certificate %v; want all three", title, shot, selfSigned)
	}
	last := -1
	for _, step := range []string{" -headless ", " katana ", "nuclei-templates/ssl/", "http/technologies/", " ffuf -w "} {
		at := strings.Index(log, step)
		if at <= last {
			t.Errorf("%q is missing or runs too early (ffuf has to come last):\n%s", step, log)
		}
		last = at
	}

	target, status, reason, _ = run(dockerReply{When: "nuclei-templates/ssl/", Err: "[FTL] no templates", Exit: 1})
	if status != "error" || !strings.Contains(reason, "the others were saved. SSL checks: no templates") {
		t.Errorf("a failed step ended the scan as %s %q", status, reason)
	}
	if title, shot, selfSigned := stored(target); title != "Lab" || !shot || selfSigned {
		t.Errorf("after a failed certificate step: title %q, screenshot %v, self-signed %v", title, shot, selfSigned)
	}
}

func TestFfufStoppedEarlyIgnoresTheProgressLine(t *testing.T) {
	for stderr, want := range map[string]string{
		":: Progress: [2403/5000] :: Job [1/1] :: 403 req/sec :: Duration: [0:00:12] :: Errors: 0 ::": "",
		"[ERR] Getting an unusual amount of 403 responses, exiting.\n":                                "Getting an unusual amount of 403 responses, exiting.",
		"[ERR] Receiving spurious errors, exiting.\n":                                                 "Receiving spurious errors, exiting.",
	} {
		if got := ffufStoppedEarly(stderr); got != want {
			t.Errorf("%q gives %q, want %q", stderr, got, want)
		}
	}
}
