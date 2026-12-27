package main

import (
	"bytes"
	"encoding/json"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"ars0n-framework-v2-server/utils"

	"github.com/gorilla/mux"
)

// An uploaded list could be replaced but never removed, and nothing showed that it was still in use.
func TestCloudEnumListsCanBeSeenAndRemoved(t *testing.T) {
	ctx := openToolScanTestDB(t)
	before := utils.CloudEnumFileDir
	utils.CloudEnumFileDir = t.TempDir()
	t.Cleanup(func() { utils.CloudEnumFileDir = before })
	target := insertLifecycleTarget(t, ctx, "Company", "workspace", "")

	save := func(config string, files map[string][2]string) *httptest.ResponseRecorder {
		t.Helper()
		var body bytes.Buffer
		form := multipart.NewWriter(&body)
		_ = form.WriteField("config", config)
		for field, file := range files {
			part, err := form.CreateFormFile(field, file[0])
			if err != nil {
				t.Fatal(err)
			}
			_, _ = part.Write([]byte(file[1]))
		}
		form.Close()
		req := httptest.NewRequest(http.MethodPost, "/", &body)
		req.Header.Set("Content-Type", form.FormDataContentType())
		rec := httptest.NewRecorder()
		saveCloudEnumConfig(rec, mux.SetURLVars(req, map[string]string{"scope_target_id": target}))
		return rec
	}
	type stored struct {
		MutationsPath string               `json:"mutations_file_path"`
		Mutations     *utils.CloudEnumFile `json:"mutations_file"`
		Brute         *utils.CloudEnumFile `json:"brute_file"`
	}
	read := func() (got stored) {
		t.Helper()
		rec := httptest.NewRecorder()
		getCloudEnumConfig(rec, mux.SetURLVars(httptest.NewRequest(http.MethodGet, "/", nil), map[string]string{"scope_target_id": target}))
		if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
			t.Fatalf("%v in %s", err, rec.Body)
		}
		return got
	}

	if rec := save(`{"keywords":["a"]}`, map[string][2]string{"mutations_file": {"my words.txt", "dev\n\nprod\n"}, "brute_file": {"../../evil.txt", "x"}}); rec.Code != 200 {
		t.Fatalf("save: %d %s", rec.Code, rec.Body)
	}
	got := read()
	if got.Mutations == nil || got.Mutations.Name != "my words.txt" || got.Mutations.Lines != 2 || got.Brute == nil || got.Brute.Name != "evil.txt" {
		t.Fatalf("the saved lists are not shown: %+v %+v", got.Mutations, got.Brute)
	}
	first := got.MutationsPath
	if save(`{"keywords":["b"]}`, nil); read().MutationsPath != first {
		t.Error("saving something else lost the list")
	}
	if save(`{"keywords":["b"]}`, map[string][2]string{"mutations_file": {"newer.txt", "one"}}); read().Mutations.Name != "newer.txt" {
		t.Error("a new upload did not replace the list")
	}
	if _, err := os.Stat(first); !os.IsNotExist(err) {
		t.Errorf("the replaced file stays on the disk: %v", err)
	}
	second := read().MutationsPath
	if rec := save(`{"keywords":["b"],"remove_mutations_file":true}`, nil); rec.Code != 200 {
		t.Fatalf("remove: %d %s", rec.Code, rec.Body)
	}
	if got := read(); got.Mutations != nil || got.MutationsPath != "" || got.Brute == nil {
		t.Errorf("after removing one list: %+v", got)
	}
	if _, err := os.Stat(second); !os.IsNotExist(err) {
		t.Errorf("the removed file stays on the disk: %v", err)
	}

	rec := save(`{"keywords":["b"],"dns_resolver_mode":"multiple","resolver_config":"custom"}`, nil)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "Upload a file with resolvers") {
		t.Errorf("own resolvers without a file: %d %s", rec.Code, rec.Body)
	}
}
