package utils

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// An export that broke off used to end as a proper gzip file with a 200, and an import of it could
// load a part of the target and call that a success.

type cancelOnWrite struct {
	http.ResponseWriter
	cancel func()
}

func (c cancelOnWrite) Write(p []byte) (int, error) {
	c.cancel()
	return c.ResponseWriter.Write(p)
}

func bundleTarget(t *testing.T) quietBundle {
	t.Helper()
	b := newQuietBundle(t)
	if _, _, _, failed, skipped, err := importBundleStreamV2(context.Background(), bytes.NewReader(b.build(t, "2.0", nil))); err != nil || failed+skipped > 0 {
		t.Fatalf("a whole file from before the end mark must load: failed=%d skipped=%d err=%v", failed, skipped, err)
	}
	return b
}

func exportOverHTTP(t *testing.T, target string, handler http.HandlerFunc) ([]byte, error) {
	t.Helper()
	srv := httptest.NewServer(handler)
	defer srv.Close()
	resp, err := http.Post(srv.URL, "application/json", strings.NewReader(`{"scope_target_ids":["`+target+`"]}`))
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("status %d", resp.StatusCode)
	}
	return io.ReadAll(resp.Body)
}

func TestExportThatBreaksOffIsAFailedDownload(t *testing.T) {
	triageTestDB(t)
	b := bundleTarget(t)
	// The header of the file goes out, then every query for a table fails.
	file, err := exportOverHTTP(t, b.target, func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithCancel(r.Context())
		defer cancel()
		HandleDatabaseExport(cancelOnWrite{w, cancel}, r.WithContext(ctx))
	})
	if err == nil {
		t.Fatalf("the browser got a finished download of %d bytes", len(file))
	}

	ctx, cancel := context.WithCancel(context.Background())
	prep, perr := prepareBundleExport(ctx, []string{b.target}, false)
	if perr != nil {
		t.Fatal(perr)
	}
	cancel()
	if _, err := streamBundleExport(ctx, io.Discard, prep); err == nil {
		t.Error("tables that could not be read were left out without an error")
	}
}

func TestIncompleteFileIsNamedAndImportsNothing(t *testing.T) {
	ctx := triageTestDB(t)
	b := bundleTarget(t)
	file, err := exportOverHTTP(t, b.target, HandleDatabaseExport)
	if err != nil {
		t.Fatal(err)
	}
	gz, err := gzip.NewReader(bytes.NewReader(file))
	if err != nil {
		t.Fatal(err)
	}
	whole, err := io.ReadAll(gz)
	if err != nil {
		t.Fatal(err)
	}
	var end struct {
		ExportEnd bundleEnd `json:"export_end"`
	}
	if err := json.Unmarshal(whole, &end); err != nil || end.ExportEnd.Rows["scope_targets"] != 1 || end.ExportEnd.Rows["auto_scan_sessions"] != 2 {
		t.Fatalf("end mark = %+v, err = %v", end.ExportEnd, err)
	}
	if _, err := dbPool.Exec(ctx, `DELETE FROM scope_targets WHERE id = $1`, b.target); err != nil {
		t.Fatal(err)
	}
	stored := func() (n int) {
		if err := dbPool.QueryRow(ctx, `SELECT count(*) FROM scope_targets WHERE id = $1`, b.target).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}

	mark := bytes.LastIndex(whole, []byte(`,"export_end"`))
	tables := bytes.Index(whole, []byte(`,"table_data"`))
	parts := map[string][]byte{
		"no end mark":                 append(append([]byte{}, whole[:mark]...), '}'),
		"a table is gone":             bytes.Replace(whole, []byte(`"cewl_scans":[`), []byte(`"cewl_scans":[],"other":[`), 1),
		"old file, ends after a part": bytes.Replace(whole[:tables], []byte(`"version":"2.1"`), []byte(`"version":"2.0"`), 1),
	}
	for cut := bytes.IndexByte(whole, ','); cut < len(whole)-1; cut += len(whole)/5 + 1 {
		parts[fmt.Sprintf("first %d of %d bytes", cut, len(whole))] = whole[:cut]
	}
	for name, part := range parts {
		if _, _, _, _, _, err := processBundleImportJSON(ctx, part); !errors.Is(err, ErrBundleIncomplete) {
			t.Errorf("%s: err = %v", name, err)
		}
		if stored() != 0 {
			t.Fatalf("%s: a part of the file was stored", name)
		}
	}

	// What a person reads, for both ways that take the file itself.
	upload := func(data []byte) *httptest.ResponseRecorder {
		var body bytes.Buffer
		form := multipart.NewWriter(&body)
		field, _ := form.CreateFormFile("file", "export.rs0n")
		_, _ = field.Write(data)
		_ = form.Close()
		req := httptest.NewRequest(http.MethodPost, "/", &body)
		req.Header.Set("Content-Type", form.FormDataContentType())
		rec := httptest.NewRecorder()
		HandleDatabaseImport(rec, req)
		return rec
	}
	encoded := func(data []byte) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		HandleDatabaseImportBase64(rec, httptest.NewRequest(http.MethodPost, "/", strings.NewReader(`{"data":"`+base64.StdEncoding.EncodeToString(data)+`"}`)))
		return rec
	}
	for how, send := range map[string]func([]byte) *httptest.ResponseRecorder{"upload": upload, "base64": encoded} {
		for _, cut := range []int{len(file) / 2, len(file) - 4} {
			rec := send(file[:cut])
			if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "is incomplete") || stored() != 0 {
				t.Errorf("%s of %d of %d bytes: %d %s", how, cut, len(file), rec.Code, rec.Body)
			}
		}
	}
	if rec := upload(file); rec.Code != http.StatusOK || stored() != 1 {
		t.Errorf("the whole file: %d %s", rec.Code, rec.Body)
	}
}
