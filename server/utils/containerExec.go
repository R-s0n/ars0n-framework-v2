package utils

import (
	"context"
	"log"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// DefaultScanWallClockTimeout bounds long-running containerized scans so a hung tool cannot hold
// resources indefinitely. Operators can override with ARS0N_SCAN_TIMEOUT_MINUTES.
const DefaultScanWallClockTimeout = 60 * time.Minute

// ScanWallClockTimeout returns the configured wall-clock timeout for a scan command, falling back
// to fallback (or DefaultScanWallClockTimeout if <= 0).
func ScanWallClockTimeout(fallback time.Duration) time.Duration {
	if raw := strings.TrimSpace(os.Getenv("ARS0N_SCAN_TIMEOUT_MINUTES")); raw != "" {
		if mins, err := strconv.Atoi(raw); err == nil && mins > 0 {
			return time.Duration(mins) * time.Minute
		}
	}
	if fallback > 0 {
		return fallback
	}
	return DefaultScanWallClockTimeout
}

// TagDockerArgsWithScanID inserts ARS0N_SCAN_ID (and label ars0n.scan_id for `docker run`) into
// docker exec/run argv unless the tag is already present.
func TagDockerArgsWithScanID(args []string, scanID string) []string {
	if scanID == "" || len(args) == 0 {
		return args
	}
	envNeedle := discoveryScanEnvVar + "=" + scanID
	for _, a := range args {
		if a == envNeedle || strings.Contains(a, discoveryScanEnvVar+"=") {
			return args
		}
	}
	// Handle full binary path like /usr/bin/docker as well as bare "docker" or subcommand-first slices.
	if len(args) > 0 && (args[0] == "docker" || strings.HasSuffix(args[0], "/docker")) {
		tagged := tagDiscoveryDockerArgs(args[1:], scanID)
		out := make([]string, 0, len(tagged)+1)
		out = append(out, args[0])
		return append(out, tagged...)
	}
	return tagDiscoveryDockerArgs(args, scanID)
}

// DockerTargetFromArgs inspects docker argv (with or without leading "docker" binary) and returns
// whether it is a `docker run` invocation and, for `docker exec`, the target container name.
func DockerTargetFromArgs(args []string) (isRun bool, container string) {
	if len(args) == 0 {
		return false, ""
	}
	i := 0
	if args[0] == "docker" || strings.HasSuffix(args[0], "/docker") {
		i = 1
	}
	if i >= len(args) {
		return false, ""
	}
	switch args[i] {
	case "run":
		return true, ""
	case "exec":
		i++
		for i < len(args) {
			a := args[i]
			if !strings.HasPrefix(a, "-") {
				return false, a
			}
			// Value-taking docker exec flags without inline '=' consume the next token.
			switch a {
			case "-e", "--env", "-u", "--user", "-w", "--workdir", "--env-file", "--detach-keys":
				i += 2
			default:
				i++
			}
		}
	}
	return false, ""
}

// KillTaggedProcess terminates all processes tagged with ARS0N_SCAN_ID=scanID inside container,
// or removes ephemeral containers carrying label ars0n.scan_id=scanID when container is empty.
func KillTaggedProcess(ctx context.Context, container, scanID string) (int, error) {
	if scanID == "" {
		return 0, nil
	}
	if ctx == nil || ctx.Err() != nil {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
	}
	if container != "" {
		return killTaggedInContainer(ctx, container, scanID)
	}
	return removeLabelledContainers(ctx, scanID)
}

// remoteKillFn is indirection used so unit tests can verify cancel/timeout kill triggering without
// requiring a live Docker daemon.
var remoteKillFn = func(isRun bool, container, scanID string) {
	if scanID == "" {
		return
	}
	kctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if isRun {
		if n, err := removeLabelledContainers(kctx, scanID); err != nil {
			log.Printf("[WARN] Failed to remove labelled container for scan %s: %v", scanID, err)
		} else if n > 0 {
			log.Printf("[INFO] Removed %d container(s) on timeout/cancel for scan %s", n, scanID)
		}
		return
	}
	if container != "" {
		if n, err := killTaggedInContainer(kctx, container, scanID); err != nil {
			log.Printf("[WARN] Failed to kill tagged process in %s for scan %s: %v", container, scanID, err)
		} else if n > 0 {
			log.Printf("[INFO] Killed %d tagged process(es) in %s on timeout/cancel for scan %s", n, container, scanID)
		}
	}
}

// NewTaggedDockerCommand builds an exec.CommandContext for a docker exec/run invocation with
// ARS0N_SCAN_ID tagging and a background watcher that terminates the remote container process (or
// removes the ephemeral container) if ctx is cancelled or times out before cleanup is called.
//
// Callers MUST invoke the returned cleanup function once cmd.Run()/Output()/CombinedOutput()
// returns (avoid deferring inside loops; call cleanup() immediately after the command finishes).
func NewTaggedDockerCommand(ctx context.Context, scanID string, args []string) (*exec.Cmd, func()) {
	tagged := TagDockerArgsWithScanID(args, scanID)
	bin := "docker"
	cmdArgs := tagged
	if len(tagged) > 0 && (tagged[0] == "docker" || strings.HasSuffix(tagged[0], "/docker")) {
		bin = tagged[0]
		cmdArgs = tagged[1:]
	}
	cmd := exec.CommandContext(ctx, bin, cmdArgs...)
	isRun, container := DockerTargetFromArgs(tagged)

	if scanID == "" || (!isRun && container == "") {
		return cmd, func() {}
	}

	done := make(chan struct{})
	var finished atomic.Bool
	var killOnce sync.Once
	triggerKill := func() {
		killOnce.Do(func() {
			remoteKillFn(isRun, container, scanID)
		})
	}

	go func() {
		select {
		case <-done:
			return
		case <-ctx.Done():
			if finished.Load() {
				return
			}
			triggerKill()
		}
	}()

	var stopOnce sync.Once
	cleanup := func() {
		stopOnce.Do(func() {
			finished.Store(true)
			close(done)
			if ctx.Err() != nil {
				triggerKill()
			}
		})
	}
	return cmd, cleanup
}

// --- Active per-target scan registry (for clean DeleteScopeTarget teardown) ---

type activeTargetScan struct {
	scanID    string
	container string
	isRun     bool
	cancel    context.CancelFunc
}

var (
	targetScansMu sync.Mutex
	targetScans   = map[string]map[string]*activeTargetScan{} // scopeTargetID -> scanID -> entry
)

// RegisterTargetScan records an active scan for scopeTargetID so deleting the target cancels its
// context and terminates any container process carrying its scan ID. Returns an unregister func.
func RegisterTargetScan(scopeTargetID, scanID, container string, isRun bool, cancel context.CancelFunc) func() {
	if scopeTargetID == "" || scanID == "" {
		return func() {}
	}
	targetScansMu.Lock()
	if targetScans[scopeTargetID] == nil {
		targetScans[scopeTargetID] = map[string]*activeTargetScan{}
	}
	targetScans[scopeTargetID][scanID] = &activeTargetScan{
		scanID:    scanID,
		container: container,
		isRun:     isRun,
		cancel:    cancel,
	}
	targetScansMu.Unlock()

	var once sync.Once
	return func() {
		once.Do(func() {
			targetScansMu.Lock()
			if m := targetScans[scopeTargetID]; m != nil {
				delete(m, scanID)
				if len(m) == 0 {
					delete(targetScans, scopeTargetID)
				}
			}
			targetScansMu.Unlock()
		})
	}
}

// CancelAllScansForTarget cancels every registered in-flight scan context and terminates its
// remote container processes for scopeTargetID. Returns the number of tracked scans signalled.
func CancelAllScansForTarget(scopeTargetID string) int {
	if scopeTargetID == "" {
		return 0
	}
	targetScansMu.Lock()
	entries := make([]*activeTargetScan, 0, len(targetScans[scopeTargetID]))
	for _, e := range targetScans[scopeTargetID] {
		entries = append(entries, e)
	}
	delete(targetScans, scopeTargetID)
	targetScansMu.Unlock()

	for _, e := range entries {
		if e.cancel != nil {
			e.cancel()
		}
		if e.isRun || e.container != "" {
			go remoteKillFn(e.isRun, e.container, e.scanID)
		}
	}
	return len(entries)
}
