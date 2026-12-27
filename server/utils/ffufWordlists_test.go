package utils

import (
	"bytes"
	"encoding/json"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gorilla/mux"
)

func uploadWordlistForTest(t *testing.T, name, content string) (int, map[string]any) {
	t.Helper()
	body := &bytes.Buffer{}
	form := multipart.NewWriter(body)
	part, err := form.CreateFormFile("wordlist", name)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = part.Write([]byte(content))
	form.Close()
	req := httptest.NewRequest(http.MethodPost, "/ffuf-wordlists/upload", body)
	req.Header.Set("Content-Type", form.FormDataContentType())
	rec := httptest.NewRecorder()
	UploadFFUFWordlist(rec, req)
	out := map[string]any{}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("%v: %s", err, rec.Body.String())
	}
	return rec.Code, out
}

func TestWordlistsFromUploadsAndTheFolder(t *testing.T) {
	ctx := triageTestDB(t)
	folder := t.TempDir()
	oldFolders, oldCustom := ffufWordlistFolders, ffufCustomWordlistDir
	ffufWordlistFolders, ffufCustomWordlistDir = []string{filepath.Join(folder, "missing"), folder}, filepath.Join(folder, "ffuf")
	t.Cleanup(func() { ffufWordlistFolders, ffufCustomWordlistDir = oldFolders, oldCustom })
	for name, content := range map[string]string{
		"ffuf-wordlist-default-small.txt": "a\nb\n",
		"ffuf-canary.txt":                 "rs0n\n",
		"api paths.txt":                   "one\ntwo\nthree",
		"UPPER.TXT":                       "x\n",
		"empty.txt":                       "",
		"blank.txt":                       "\n\n",
		"binary.txt":                      "PK\x00\x01",
		"two,lists.txt":                   "x\n",
		"notes.md":                        "x\n",
	} {
		if err := os.WriteFile(filepath.Join(folder, name), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	list := func() map[string]FFUFWordlist {
		rec := httptest.NewRecorder()
		GetFFUFWordlists(rec, httptest.NewRequest(http.MethodGet, "/ffuf-wordlists", nil))
		var rows []FFUFWordlist
		if err := json.Unmarshal(rec.Body.Bytes(), &rows); err != nil {
			t.Fatal(err)
		}
		out := map[string]FFUFWordlist{}
		for _, row := range rows {
			if _, twice := out[row.ID]; twice {
				t.Errorf("%s is listed twice", row.ID)
			}
			out[row.ID] = row
		}
		return out
	}
	got := list()
	if wl := got["builtin-small"]; wl.Size != 2 || wl.Source != "builtin" {
		t.Errorf("built-in: %+v", wl)
	}
	if wl := got["file:api paths.txt"]; wl.Size != 3 || wl.Source != "folder" || wl.Name != "api paths.txt" {
		t.Errorf("folder file whose last line has no line break: %+v", wl)
	}
	if got["file:UPPER.TXT"].Size != 1 {
		t.Errorf("a .TXT file is not listed: %v", got)
	}
	for id := range got {
		for _, never := range []string{"canary", "empty", "blank", "binary", "two,", "notes", "file:ffuf-wordlist"} {
			if strings.Contains(id, never) {
				t.Errorf("%s should not be offered", id)
			}
		}
	}

	for name, content := range map[string]string{"empty.txt": "", "blank.txt": " \r\n\n", "image.txt": "\x89PNG\r\n\x00\x00"} {
		if code, out := uploadWordlistForTest(t, name, content); code != 400 || out["error"] != "wordlist_refused" {
			t.Errorf("%s was accepted: %d %v", name, code, out)
		}
	}
	if left, _ := os.ReadDir(ffufCustomWordlistDir); len(left) != 0 {
		t.Errorf("a refused file was kept: %v", left)
	}

	code, out := uploadWordlistForTest(t, "mine, v2:final.txt", "admin\nlogin\nbackup")
	id, _ := out["id"].(string)
	path, _ := out["path"].(string)
	if code != 200 || out["size"] != 3.0 || out["name"] != "mine, v2:final.txt" || strings.ContainsAny(filepath.Base(path), ",: ") {
		t.Fatalf("upload: %d %v", code, out)
	}
	if saved, err := os.ReadFile(path); err != nil || string(saved) != "admin\nlogin\nbackup" {
		t.Fatalf("saved file: %q %v", saved, err)
	}
	if wl := list()[id]; wl.Source != "uploaded" || wl.Size != 3 {
		t.Errorf("the uploaded list is not offered: %+v", wl)
	}

	del := func(id string) (int, string) {
		rec := httptest.NewRecorder()
		DeleteFFUFWordlist(rec, mux.SetURLVars(httptest.NewRequest(http.MethodDelete, "/", nil), map[string]string{"wordlist_id": id}))
		return rec.Code, rec.Body.String()
	}
	if code, body := del("file:api paths.txt"); code != 400 || !strings.Contains(body, "Delete the file there") {
		t.Errorf("deleting a folder file: %d %s", code, body)
	}
	if code, body := del(id); code != 200 {
		t.Errorf("delete: %d %s", code, body)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Errorf("the file is still there: %v", err)
	}
	if _, still := list()[id]; still {
		t.Error("the deleted list is still offered")
	}
	_ = ctx
}

func TestFolderWordlistIDsStayInTheFolder(t *testing.T) {
	for id, ok := range map[string]bool{
		"file:paths.txt": true, "file:my list.TXT": true,
		"file:../secret.txt": false, "file:a/b.txt": false, `file:a\b.txt`: false, "file:.txt": false,
		"file:a.txt:FUZZ.txt": false, "file:a.txt,b.txt": false, "file:notes.md": false, "paths.txt": false,
	} {
		if _, got := folderWordlistName(id); got != ok {
			t.Errorf("%q: %v", id, got)
		}
	}
	if _, err := resolveWordlist("file:../../etc/passwd", ""); err == nil || !strings.Contains(err.Error(), "wordlists folder") {
		t.Errorf("a path outside the folder: %v", err)
	}
}
