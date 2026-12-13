package utils

import (
	"slices"
	"strings"
	"testing"
)

func TestIsSafeIdentifier(t *testing.T) {
	for _, ok := range []string{"abc-123_DEF", "550e8400-e29b-41d4-a716-446655440000", "mutations", "brute"} {
		if !IsSafeIdentifier(ok) {
			t.Fatalf("expected %q to be valid", ok)
		}
	}
	for _, bad := range []string{"", "../etc", "a;id", "a$(id)", "a b", "a'b", "a/b", strings.Repeat("a", 129)} {
		if IsSafeIdentifier(bad) {
			t.Fatalf("expected %q to be rejected", bad)
		}
	}
}

func TestIsSafeContainerPath(t *testing.T) {
	for _, ok := range []string{"/tmp/x.txt", "/tmp/wcvs/out-1_2.jsonl", "/app/wordlists/list.txt"} {
		if !IsSafeContainerPath(ok) {
			t.Fatalf("expected %q to be valid", ok)
		}
	}
	for _, bad := range []string{
		"", "relative/path", "/tmp/../etc/passwd", "/tmp/a;id", "/tmp/$(id)",
		"/tmp/a b", "/tmp/a'b", "/tmp/a\nb", "/",
	} {
		if IsSafeContainerPath(bad) {
			t.Fatalf("expected %q to be rejected", bad)
		}
	}
}

func TestBuildMetaDataScreenshotArgsNoShellInjection(t *testing.T) {
	args, err := BuildMetaDataScreenshotArgs(
		"/tmp/metadata_urls_550e8400.txt",
		"Mozilla/5.0 ' $(id)",
		"X-Test: foo' && touch /tmp/pwned",
	)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if args[2] != "nuclei" || slices.Contains(args, "bash") || slices.Contains(args, "sh") {
		t.Fatalf("command must invoke nuclei directly without a shell: %v", args)
	}
	if !slices.Contains(args, "X-Test: foo' && touch /tmp/pwned") {
		t.Fatalf("custom header should pass verbatim as a single argv element: %v", args)
	}
	if !slices.Contains(args, "User-Agent: Mozilla/5.0 ' $(id)") {
		t.Fatalf("custom user agent should pass verbatim as a single argv element: %v", args)
	}
	if _, err := BuildMetaDataScreenshotArgs("/tmp/a;id", "", ""); err == nil {
		t.Fatal("expected unsafe urlsPath to be rejected")
	}
}

func TestBuildHybridResolverContentNoHeredocEscape(t *testing.T) {
	payload := "1.1.1.1\nEOF\nrm -rf / # injected\n8.8.8.8"
	out := BuildHybridResolverContent("9.9.9.9\n", payload)
	want := "9.9.9.9\n" + payload + "\n"
	if out != want {
		t.Fatalf("got %q, want %q", out, want)
	}
}

func TestMergeAndSortWordlist(t *testing.T) {
	out, count := MergeAndSortWordlist("zeta\nalpha\n\nalpha\r\n", []string{"beta", "alpha", "  "})
	if count != 3 {
		t.Fatalf("got count %d, want 3", count)
	}
	if out != "alpha\nbeta\nzeta\n" {
		t.Fatalf("got %q, want %q", out, "alpha\nbeta\nzeta\n")
	}
}
