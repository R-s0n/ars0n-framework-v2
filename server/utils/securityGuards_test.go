package utils

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestIsSafeFFUFWordlistPath(t *testing.T) {
	base := t.TempDir()
	goodFile := filepath.Join(base, "uuid_wordlist.txt")
	if err := os.WriteFile(goodFile, []byte("admin\n"), 0644); err != nil {
		t.Fatalf("write good file: %v", err)
	}

	if got, ok := isSafeFFUFWordlistPath(base, goodFile); !ok || got == "" {
		t.Fatalf("expected %s to be accepted inside %s", goodFile, base)
	}

	outsideDir := t.TempDir()
	outsideFile := filepath.Join(outsideDir, "secret.txt")
	if err := os.WriteFile(outsideFile, []byte("secret"), 0644); err != nil {
		t.Fatalf("write outside file: %v", err)
	}

	bad := []string{
		"",
		base,
		filepath.Join(base, "..", filepath.Base(outsideDir), "secret.txt"),
		outsideFile,
		"/etc/passwd",
		filepath.Join(base, "foo\x00bar"),
	}
	for _, cand := range bad {
		if _, ok := isSafeFFUFWordlistPath(base, cand); ok {
			t.Errorf("expected path %q to be rejected outside %s", cand, base)
		}
	}
}

func TestBuildHackerOneURLsRejectTraversalAndInjection(t *testing.T) {
	u, err := buildHackerOneProgramURL("security_program-1")
	if err != nil {
		t.Fatalf("expected valid handle to succeed, got: %v", err)
	}
	if u != "https://api.hackerone.com/v1/hackers/programs/security_program-1?include=structured_scopes" {
		t.Fatalf("unexpected program URL: %s", u)
	}

	badHandles := []string{
		"",
		"../reports",
		"foo/bar",
		"foo?admin=1",
		"foo#frag",
		"foo bar",
		"-starts-with-dash",
		strings.Repeat("a", 101),
	}
	for _, h := range badHandles {
		if _, err := buildHackerOneProgramURL(h); err == nil {
			t.Errorf("expected invalid HackerOne handle %q to be rejected", h)
		}
	}

	listURL, err := buildHackerOneProgramsListURL("50", "2")
	if err != nil {
		t.Fatalf("expected valid list params to succeed, got: %v", err)
	}
	if !strings.Contains(listURL, "page%5Bsize%5D=50") || !strings.Contains(listURL, "page%5Bnumber%5D=2") {
		t.Fatalf("unexpected list URL: %s", listURL)
	}

	badPages := [][2]string{
		{"0", ""},
		{"101", ""},
		{"10&filter=evil", ""},
		{"10", "0"},
		{"10", "1&evil=1"},
		{"abc", ""},
	}
	for _, p := range badPages {
		if _, err := buildHackerOneProgramsListURL(p[0], p[1]); err == nil {
			t.Errorf("expected invalid pagination (%q, %q) to be rejected", p[0], p[1])
		}
	}
}
