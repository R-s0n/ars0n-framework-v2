package utils

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
)

// The Metadata scan, the screenshot scan and the Nuclei scan share one Nuclei container and can run at
// the same time. Everything here keeps one run's files and errors apart from another's.

const nucleiContainer = "ars0n-framework-v2-nuclei-1"

// Every open page costs about 50 processes and 120 MB in the Nuclei container. Five pages take the
// same time as ten on a normal machine and need half of that.
const (
	defaultScreenshotPages = 5
	maxHeadlessPages       = 20
	// A page that hangs costs up to 45 seconds, and a second try is not worth hours when a whole network
	// went away.
	maxScreenshotRetryTime = 15 * time.Minute
)

// screenshotPages is how many pages a screenshot run opens at once when its own settings do not say so.
func screenshotPages() int {
	return min(max(GetRateLimit("nuclei_screenshot"), 1), maxHeadlessPages)
}

// headlessSlot is held by the one browser job that runs in the Nuclei container. Browsers are what
// fills its process and memory limits, so the other jobs wait for their turn.
var headlessSlot = make(chan struct{}, 1)

// takeHeadlessSlot waits until no other browser job runs. ok is false when the scan was stopped
// while it waited. Take it before the scan's own time limit starts, so waiting costs no scan time.
func takeHeadlessSlot(ctx context.Context, kind, scanID string) (release func(), ok bool) {
	free := func() { <-headlessSlot }
	select {
	case headlessSlot <- struct{}{}:
		return free, true
	default:
	}
	log.Printf("[INFO] %s scan %s waits for another browser job to finish", kind, scanID)
	ReportScanProgress(ctx, kind, scanID, 0, 0, "Waiting for another browser scan to finish", "")
	shown := time.Now()
	select {
	case headlessSlot <- struct{}{}:
	case <-ctx.Done():
		return nil, false
	}
	// Progress is written at most once a second, so an earlier write would be dropped.
	_ = sleepCtx(ctx, time.Until(shown.Add(1100*time.Millisecond)))
	ReportScanProgress(ctx, kind, scanID, 0, 0, "", "")
	return free, true
}

// screenshotTimeLimit grows with the number of pages. 45 seconds covers a page that uses up its
// timeout, so a run that is still going after this hangs.
func screenshotTimeLimit(urls, pagesAtOnce int) time.Duration {
	if pagesAtOnce < 1 {
		pagesAtOnce = 1
	}
	rounds := (urls + pagesAtOnce - 1) / pagesAtOnce
	return ScanWallClockTimeout(5*time.Minute + time.Duration(rounds)*45*time.Second)
}

// flagNumber reads the number after a flag, or fallback when the flag is missing.
func flagNumber(args []string, arity map[string]int, flag string, fallback int) int {
	at := wildcardFlagIndex(args, arity, flag)
	if at < 0 || at+1 >= len(args) {
		return fallback
	}
	n, err := strconv.Atoi(args[at+1])
	if err != nil {
		return fallback
	}
	return n
}

// limitHeadlessPages lowers the two headless settings of a Nuclei scan when together they would open
// more than maxHeadlessPages pages at once. Nuclei opens one for each template and host.
func limitHeadlessPages(args []string) ([]string, string) {
	if wildcardFlagIndex(args, nucleiWildcardBaseArity, "-headless") < 0 {
		return args, ""
	}
	hosts := flagNumber(args, nucleiWildcardBaseArity, "-hbs", 10)
	templates := flagNumber(args, nucleiWildcardBaseArity, "-headc", 10)
	if hosts*templates <= maxHeadlessPages {
		return args, ""
	}
	const hostLimit = 5
	hosts = min(hosts, hostLimit)
	templates = min(templates, maxHeadlessPages/hostLimit)
	limited := append([]string{}, args...)
	for flag, value := range map[string]int{"-hbs": hosts, "-headc": templates} {
		if at := wildcardFlagIndex(limited, nucleiWildcardBaseArity, flag); at >= 0 && at+1 < len(limited) {
			limited[at+1] = strconv.Itoa(value)
		} else {
			limited = append(limited, flag, strconv.Itoa(value))
		}
	}
	return limited, fmt.Sprintf("The browser opens at most %d pages at once, so this ran with -hbs %d and -headc %d.",
		maxHeadlessPages, hosts, templates)
}

// nucleiFailureReason picks the line that says why Nuclei stopped. Its exit status is 1 for every
// cause, so without this the person sees "exit status 1".
func nucleiFailureReason(runErr error, stderr string) string {
	if toolWasKilled(runErr) {
		return toolKilledReason
	}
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

// collect stores every image this run took and returns one JSON line per image, plus the addresses
// without one. Files are looked up by the name their URL gives, because the name cannot be turned
// back: "_" may be a slash or part of the host.
func (s nucleiScreenshotRun) collect(ctx context.Context, scopeTargetID string, urls []string) (results, missing []string, err error) {
	lsCtx, lsCancel := scanHousekeepingCtx(ctx)
	listing, err := exec.CommandContext(lsCtx, "docker", "exec", nucleiContainer, "sh", "-c",
		`[ -d "$1" ] && ls -1 "$1" || true`, "_", s.folder()).Output()
	lsCancel()
	if err != nil {
		return nil, nil, fmt.Errorf("could not list the screenshots: %w", err)
	}
	urlOf := make(map[string]string, len(urls))
	for _, u := range urls {
		urlOf[screenshotFileName(u)] = u
	}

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
		delete(urlOf, file)
	}
	for _, u := range urls {
		if _, open := urlOf[screenshotFileName(u)]; open {
			missing = append(missing, u)
		}
	}
	return results, missing, nil
}

// tryAgain opens the pages without an image once more, one at a time, because a page that did not load
// beside others often loads alone. argv is the command of the first run and listPath its list of pages.
func (s nucleiScreenshotRun) tryAgain(ctx context.Context, scanID, scopeTargetID string, argv []string, listPath string, missing []string) (results, stillMissing []string) {
	if len(missing) == 0 || ctx.Err() != nil {
		return nil, missing
	}
	again := nucleiScreenshotRun{id: s.id + "-again"}
	defer again.cleanup(ctx)
	writeCtx, writeCancel := scanHousekeepingCtx(ctx)
	err := writeContainerFile(writeCtx, nucleiContainer, listPath, strings.Join(missing, "\n")+"\n")
	writeCancel()
	if err != nil {
		log.Printf("[WARN] The pages without a screenshot could not be tried again: %v", err)
		return nil, missing
	}
	argv = slices.Clone(argv)
	for i, arg := range argv {
		if i > 0 && argv[i-1] == "-hbs" {
			argv[i] = "1"
		} else if arg == s.templateArgs()[1] {
			argv[i] = again.templateArgs()[1]
		}
	}
	log.Printf("[INFO] Scan %s tries %d pages without a screenshot again", scanID, len(missing))
	limit := screenshotTimeLimit(len(missing), 1)
	if limit > maxScreenshotRetryTime {
		limit = maxScreenshotRetryTime
	}
	runCtx, runCancel := RunWithTimeLimit(ctx, limit)
	defer runCancel()
	cmd, stopWatch := NewTaggedDockerCommand(runCtx, scanID, argv)
	out, err := cmd.CombinedOutput()
	stopWatch()
	if err != nil {
		log.Printf("[WARN] The second try for screenshots of scan %s ended early: %v %s", scanID, err, nucleiFailureReason(err, string(out)))
	}
	results, stillMissing, err = again.collect(ctx, scopeTargetID, missing)
	if err != nil {
		return nil, missing
	}
	return results, stillMissing
}

// missingScreenshotsNote names the pages that gave no image, or is "" when all did. Nuclei ends
// normally and prints nothing about them.
func missingScreenshotsNote(missing []string, total int) string {
	const shown = 5
	if len(missing) == 0 {
		return ""
	}
	names := missing
	more := ""
	if len(missing) > shown {
		names, more = missing[:shown], fmt.Sprintf(" and %d more", len(missing)-shown)
	}
	return fmt.Sprintf("%d of %d pages gave no screenshot: %s%s.", len(missing), total, strings.Join(names, ", "), more)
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
