package main

import (
	"encoding/json"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"testing"
	"testing/fstest"

	"ars0n-framework-v2-server/utils"
)

func TestEmbeddedDocsIndexFileSearchAndImageGuards(t *testing.T) {
	sub, err := fs.Sub(docsFiles, "docs")
	if err != nil {
		t.Fatalf("fs.Sub docs: %v", err)
	}
	count := utils.SetDocsFS(sub, "2.0.0-beta.1")
	if count < 225 {
		t.Fatalf("expected at least 225 embedded docs pages, got %d", count)
	}

	r := buildRouter()
	authed := func(req *http.Request) *http.Request {
		u := &utils.AuthUser{ID: "00000000-0000-0000-0000-000000000001", Email: "docs@test.local", Role: "member", AuthMethod: "session"}
		return req.WithContext(utils.WithAuthUser(req.Context(), u))
	}

	// 1. GET /docs returns version, contents, pages (>=225), and errors catalog.
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, authed(httptest.NewRequest(http.MethodGet, "/docs", nil)))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /docs returned %d: %s", rec.Code, rec.Body.String())
	}
	var idx struct {
		Version    string `json:"version"`
		TotalPages int    `json:"total_pages"`
		Contents   struct {
			Sections []struct {
				ID string `json:"id"`
			} `json:"sections"`
		} `json:"contents"`
		Errors []struct {
			ID string `json:"id"`
		} `json:"errors"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &idx); err != nil {
		t.Fatalf("decode /docs: %v", err)
	}
	if idx.TotalPages < 225 {
		t.Fatalf("total_pages = %d, want at least 225", idx.TotalPages)
	}
	if len(idx.Errors) < 15 {
		t.Fatalf("expected errors catalog embedded from _data/errors.json, got %d entries", len(idx.Errors))
	}

	// 2. GET /docs/file returns stripped frontmatter and valid content.
	recFile := httptest.NewRecorder()
	r.ServeHTTP(recFile, authed(httptest.NewRequest(http.MethodGet, "/docs/file?path=run/update-the-framework&full=true", nil)))
	if recFile.Code != http.StatusOK {
		t.Fatalf("GET /docs/file returned %d: %s", recFile.Code, recFile.Body.String())
	}
	var fileResp struct {
		Title   string `json:"title"`
		Type    string `json:"type"`
		Content string `json:"content"`
	}
	if err := json.Unmarshal(recFile.Body.Bytes(), &fileResp); err != nil {
		t.Fatalf("decode /docs/file: %v", err)
	}
	if fileResp.Title != "Update the framework" || fileResp.Type != "how-to" || fileResp.Content == "" {
		t.Fatalf("unexpected file payload: %+v", fileResp)
	}

	// 3. Traversal and unindexed paths must fail with 400 or 404.
	for _, bad := range []string{"../main.go", "/etc/passwd", "_data/errors.json", "contents.json", "does-not-exist"} {
		badRec := httptest.NewRecorder()
		r.ServeHTTP(badRec, authed(httptest.NewRequest(http.MethodGet, "/docs/file?path="+bad, nil)))
		if badRec.Code != http.StatusBadRequest && badRec.Code != http.StatusNotFound {
			t.Fatalf("GET /docs/file?path=%q returned %d, want 400/404", bad, badRec.Code)
		}
	}

	// 4. GET /docs/search finds known text and heading.
	recSearch := httptest.NewRecorder()
	r.ServeHTTP(recSearch, authed(httptest.NewRequest(http.MethodGet, "/docs/search?q=ars0n_master_key", nil)))
	if recSearch.Code != http.StatusOK {
		t.Fatalf("GET /docs/search returned %d: %s", recSearch.Code, recSearch.Body.String())
	}
	var searchResp struct {
		Returned int `json:"returned"`
		Hits     []struct {
			Path    string `json:"path"`
			Heading string `json:"heading"`
		} `json:"hits"`
	}
	if err := json.Unmarshal(recSearch.Body.Bytes(), &searchResp); err != nil {
		t.Fatalf("decode /docs/search: %v", err)
	}
	foundUpdate := false
	for _, h := range searchResp.Hits {
		if h.Path == "run/update-the-framework" {
			foundUpdate = true
			break
		}
	}
	if searchResp.Returned == 0 || !foundUpdate {
		t.Fatalf("unexpected search hits: %+v", searchResp)
	}

	// 4b. A page whose title is the query comes before pages that only mention it.
	recTitle := httptest.NewRecorder()
	r.ServeHTTP(recTitle, authed(httptest.NewRequest(http.MethodGet, "/docs/search?q=keep+a+session+alive", nil)))
	searchResp.Hits = nil
	if err := json.Unmarshal(recTitle.Body.Bytes(), &searchResp); err != nil {
		t.Fatalf("decode title search: %v", err)
	}
	if len(searchResp.Hits) == 0 || searchResp.Hits[0].Path != "guides/keep-a-session-alive" {
		t.Fatalf("title match is not first: %+v", searchResp.Hits)
	}

	// 5. GET /docs/image only allows PNG/WebP from images/ and blocks traversal or other extensions.
	synth := fstest.MapFS{
		"contents.json":          {Data: []byte(`{"sections":[]}`)},
		"images/sample.png":      {Data: []byte{0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A}},
		"images/not-allowed.svg": {Data: []byte(`<svg></svg>`)},
		"start/secret.png":       {Data: []byte{0x89, 0x50, 0x4E, 0x47}},
		"start/intro.md":         {Data: []byte("---\ntitle: Intro\n---\nHello\n")},
	}
	utils.SetDocsFS(synth, "2.0.0-beta.1")
	t.Cleanup(func() {
		if orig, e := fs.Sub(docsFiles, "docs"); e == nil {
			utils.SetDocsFS(orig, "2.0.0-beta.1")
		}
	})

	okImg := httptest.NewRecorder()
	r.ServeHTTP(okImg, authed(httptest.NewRequest(http.MethodGet, "/docs/image?name=sample.png", nil)))
	if okImg.Code != http.StatusOK || okImg.Header().Get("Content-Type") != "image/png" {
		t.Fatalf("GET /docs/image?name=sample.png returned %d (%s)", okImg.Code, okImg.Header().Get("Content-Type"))
	}
	for _, badImg := range []string{"not-allowed.svg", "../start/secret.png", "start/secret.png", "missing.png"} {
		recBad := httptest.NewRecorder()
		r.ServeHTTP(recBad, authed(httptest.NewRequest(http.MethodGet, "/docs/image?name="+badImg, nil)))
		if recBad.Code != http.StatusBadRequest && recBad.Code != http.StatusNotFound {
			t.Fatalf("GET /docs/image?name=%q returned %d, want 400/404", badImg, recBad.Code)
		}
	}
}
