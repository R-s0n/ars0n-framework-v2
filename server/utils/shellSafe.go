package utils

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
)

// IsSafeIdentifier returns true if s is a non-empty identifier containing only
// ASCII alphanumerics, hyphens, and underscores (suitable for UUIDs and scan IDs
// interpolated into container temp filenames).
func IsSafeIdentifier(s string) bool {
	if len(s) == 0 || len(s) > 128 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_') {
			return false
		}
	}
	return true
}

// IsSafeContainerPath validates an absolute path inside a tool container so it
// can never carry shell metacharacters, NUL bytes, whitespace, or parent traversal.
func IsSafeContainerPath(p string) bool {
	if len(p) < 2 || len(p) > 512 || p[0] != '/' {
		return false
	}
	for i := 0; i < len(p); i++ {
		c := p[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
			c == '/' || c == '_' || c == '-' || c == '.') {
			return false
		}
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == ".." {
			return false
		}
	}
	return true
}

// BuildMetaDataScreenshotArgs constructs the direct argv slice for capturing
// metadata screenshots via nuclei without invoking a shell.
func BuildMetaDataScreenshotArgs(urlsPath, customUserAgent, customHeader string) ([]string, error) {
	if !IsSafeContainerPath(urlsPath) {
		return nil, fmt.Errorf("unsafe container urls path: %q", urlsPath)
	}
	args := []string{
		"exec", "ars0n-framework-v2-nuclei-1",
		"nuclei",
		"-t", "/root/nuclei-templates/headless/screenshot.yaml",
		"-list", urlsPath,
		"-headless",
		"-hbs", strconv.Itoa(defaultScreenshotPages),
		"-rl", "150",
		"-timeout", "10",
		"-retries", "1",
	}
	if customHeader != "" {
		args = append(args, "-H", customHeader)
	}
	if customUserAgent != "" {
		args = append(args, "-H", "User-Agent: "+customUserAgent)
	}
	return args, nil
}

// BuildHybridResolverContent merges default resolver lines with additional
// operator-supplied resolver lines purely in Go (replacing shell heredocs).
func BuildHybridResolverContent(baseContent, additionalResolvers string) string {
	var b strings.Builder
	trimmedBase := strings.TrimRight(baseContent, "\r\n")
	if trimmedBase != "" {
		b.WriteString(trimmedBase)
		b.WriteByte('\n')
	}
	trimmedExtra := strings.TrimRight(additionalResolvers, "\r\n")
	if trimmedExtra != "" {
		b.WriteString(trimmedExtra)
		b.WriteByte('\n')
	}
	return b.String()
}

// MergeAndSortWordlist combines base wordlist lines with extra words, removes
// empty lines and duplicates, and returns a deterministically sorted newline-
// terminated wordlist.
func MergeAndSortWordlist(baseContent string, extraWords []string) (string, int) {
	seen := make(map[string]struct{})
	addLine := func(raw string) {
		line := strings.TrimSpace(raw)
		if line == "" {
			return
		}
		seen[line] = struct{}{}
	}
	for _, line := range strings.Split(baseContent, "\n") {
		addLine(line)
	}
	for _, w := range extraWords {
		addLine(w)
	}
	merged := make([]string, 0, len(seen))
	for w := range seen {
		merged = append(merged, w)
	}
	sort.Strings(merged)
	if len(merged) == 0 {
		return "", 0
	}
	return strings.Join(merged, "\n") + "\n", len(merged)
}
