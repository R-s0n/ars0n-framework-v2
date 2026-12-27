package utils

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The httpx container has no browser. With -screenshot httpx either downloads a Chromium build without a
// checksum or stops the scan with "chrome browser is not installed".
func TestHttpxNeverTakesScreenshots(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil || len(files) == 0 {
		t.Fatalf("no sources to read: %v", err)
	}
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		source, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(source), `"-screenshot"`) {
			t.Errorf("%s starts httpx with -screenshot", name)
		}
	}
}
