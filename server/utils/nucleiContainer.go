package utils

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log"
	"os/exec"
	"strings"
	"time"

	"github.com/google/uuid"
)

// The Metadata scan, the screenshot scan and the Nuclei scan share one Nuclei container and can run at
// the same time. Everything here keeps one run's files and errors apart from another's.

const nucleiContainer = "ars0n-framework-v2-nuclei-1"

// nucleiFailureReason picks the line that says why Nuclei stopped. Its exit status is 1 for every
// cause, so without this the person sees "exit status 1".
func nucleiFailureReason(runErr error, stderr string) string {
	var last string
	for _, line := range strings.Split(stripANSI(stderr), "\n") {
		line = strings.TrimSpace(line)
		if _, reason, ok := strings.Cut(line, "[FTL]"); ok {
			return strings.TrimSpace(reason)
		}
		if _, reason, ok := strings.Cut(line, "[ERR]"); ok {
			last = strings.TrimSpace(reason)
		}
	}
	if last != "" {
		return last
	}
	if runErr != nil {
		return runErr.Error()
	}
	return "Nuclei stopped without giving a reason"
}

// nucleiScreenshotRun is one run's own screenshot folder in the Nuclei container. They used to share
// /app/screenshots, and the first run to finish read and then deleted the other's images.
type nucleiScreenshotRun struct{ id string }

func newNucleiScreenshotRun(scanID string) nucleiScreenshotRun {
	if !IsSafeIdentifier(scanID) {
		scanID = uuid.New().String()
	}
	return nucleiScreenshotRun{id: scanID}
}

// templateArgs sets the screenshot template's own `dir` variable. It is relative to /app, because
// Nuclei refuses to write outside its working directory.
func (s nucleiScreenshotRun) templateArgs() []string {
	return []string{"-V", "dir=screenshots/" + s.id}
}

func (s nucleiScreenshotRun) folder() string { return "/app/screenshots/" + s.id }

func (s nucleiScreenshotRun) cleanup(ctx context.Context) {
	rmCtx, cancel := scanHousekeepingCtx(ctx)
	defer cancel()
	_ = exec.CommandContext(rmCtx, "docker", "exec", nucleiContainer, "rm", "-rf", s.folder()).Run()
}

// screenshotFileName is the template's `replace(BaseURL,"/","_")` plus the extension Nuclei adds.
func screenshotFileName(url string) string {
	return strings.ReplaceAll(strings.TrimRight(url, "/"), "/", "_") + ".png"
}

// collect stores every image this run took and returns one JSON line per image. Files are looked up by
// the name their URL gives, because the name cannot be turned back: "_" may be a slash or part of the
// host.
func (s nucleiScreenshotRun) collect(ctx context.Context, scopeTargetID string, urls []string) ([]string, error) {
	lsCtx, lsCancel := scanHousekeepingCtx(ctx)
	listing, err := exec.CommandContext(lsCtx, "docker", "exec", nucleiContainer, "sh", "-c",
		`[ -d "$1" ] && ls -1 "$1" || true`, "_", s.folder()).Output()
	lsCancel()
	if err != nil {
		return nil, fmt.Errorf("could not list the screenshots: %w", err)
	}
	urlOf := make(map[string]string, len(urls))
	for _, u := range urls {
		urlOf[screenshotFileName(u)] = u
	}

	var results []string
	for _, file := range strings.Split(string(listing), "\n") {
		file = strings.TrimSpace(file)
		if file == "" {
			continue
		}
		pageURL, known := urlOf[file]
		if !known {
			log.Printf("[WARN] Screenshot %s belongs to no URL of this scan", file)
			continue
		}
		catCtx, catCancel := scanHousekeepingCtx(ctx)
		image, err := exec.CommandContext(catCtx, "docker", "exec", nucleiContainer, "cat", s.folder()+"/"+file).Output()
		catCancel()
		if err != nil || len(image) == 0 {
			log.Printf("[WARN] Failed to read screenshot %s: %v", file, err)
			continue
		}
		pageURL = NormalizeURL(pageURL)
		encoded := base64.StdEncoding.EncodeToString(image)
		if err := UpdateTargetURLFromScreenshot(scopeTargetID, pageURL, encoded); err != nil {
			log.Printf("[WARN] Failed to store the screenshot of %s: %v", pageURL, err)
		}
		line, err := json.Marshal(struct {
			Matched    string `json:"matched"`
			Screenshot string `json:"screenshot"`
			Timestamp  string `json:"timestamp"`
		}{pageURL, encoded, time.Now().Format(time.RFC3339)})
		if err != nil {
			continue
		}
		results = append(results, string(line))
	}
	return results, nil
}

// sslFindingURLs are the forms a target URL is stored in for a "host:port" that Nuclei matched. httpx
// stores the default port, other tools do not, so an update has to match both.
func sslFindingURLs(matchedAt string) []string {
	hostPort := strings.TrimPrefix(strings.TrimPrefix(matchedAt, "https://"), "http://")
	hostPort, _, _ = strings.Cut(hostPort, "/")
	host := strings.TrimSuffix(hostPort, ":443")
	if host == hostPort && strings.LastIndexByte(host, ':') > strings.LastIndexByte(host, ']') {
		return []string{"https://" + host}
	}
	return []string{"https://" + host, "https://" + host + ":443"}
}
