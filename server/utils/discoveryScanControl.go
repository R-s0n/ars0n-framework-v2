package utils

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os/exec"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/gorilla/mux"
	"github.com/jackc/pgx/v5"
)

// Stopping a discovery scan, and removing one.
//
// Every Wildcard discovery tool (amass, the passive scrapers, httpx, the brute forcers, the JS link
// tools) starts a goroutine that runs ONE long command and writes the scan row when it returns.
// Nothing holds a handle to that goroutine, so before this file there was no way to stop a scan short
// of killing its process by hand, and no way to drop a run's stored output short of deleting the row
// in psql. Both were needed on a real engagement: a subfinder run returned 12,679 hosts nobody wanted
// merged, and an httpx run probing 31 ports per host had to be stopped with docker exec pkill.
//
// Cancel does three things, in this order:
//
//  1. Marks the row 'cancelled'. Every Update*ScanStatus that writes one of these tables carries
//     AND status IS DISTINCT FROM 'cancelled', so when the killed process makes the runner write
//     'error', or an in-process tool finishes later and writes 'success', the row stays cancelled
//     and its late result is dropped. TestDiscoveryStatusUpdatesKeepCancelled fails if one is missed.
//  2. Stops the process WHERE IT RUNS. Killing the context around `docker exec` stops the docker CLI,
//     not the tool inside the container (fuzzCancel.go has the long form of this), so a tool in a
//     long-lived container is signalled by walking /proc inside it, and amass and gau, which start
//     an ephemeral `docker run --rm` container, have that container removed.
//  3. Reports how many processes it actually signalled. Zero is reported as zero with the reason it
//     can mean, never as success, because a cancel that quietly stopped nothing would leave a tool
//     sending requests to a target the operator believes is quiet.
//
// ctl and sublist3r run in-process as HTTP clients and finish in seconds to about a minute. They are
// marked cancelled and their result is discarded when it arrives; there is no process to signal.

// discoveryScanKind is what this file needs to know about one tool.
type discoveryScanKind struct {
	// table is the scan table the runner writes. Fixed here, never taken from a request, which is
	// what makes the Sprintf'd table names below safe.
	table string

	// registryKey names the wildcard registry entry (wildcardOptions.go) that records where the tool
	// runs: a long-lived Container or an ephemeral Image. Empty for the in-process tools. Reading it
	// from the registry keeps one source of truth for container names.
	registryKey string

	// noDomainColumn is set for cewl_scans, the one table without a domain column; the scope
	// target's own domain stands in for it.
	noDomainColumn bool

	// children are tables that hold this run's rows by scan_id WITHOUT a cascading foreign key, so
	// deleting the scan row alone would leave them behind. Only amass has any; its cloud_domains and
	// service_providers rows cascade and are not listed.
	children []string
}

// discoveryScanKinds keys match the MCP run_scan tool names, plus shufflednscustom (the CeWL-wordlist
// ShuffleDNS variant, which has its own table and runs in the shuffledns container).
var discoveryScanKinds = map[string]discoveryScanKind{
	"amass":            {table: "amass_scans", registryKey: "amass", children: []string{"subdomains", "dns_records", "ips", "subnets", "asns"}},
	"sublist3r":        {table: "sublist3r_scans"},
	"assetfinder":      {table: "assetfinder_scans", registryKey: "assetfinder"},
	"gau":              {table: "gau_scans", registryKey: "gau"},
	"ctl":              {table: "ctl_scans"},
	"subfinder":        {table: "subfinder_scans", registryKey: "subfinder"},
	"httpx":            {table: "httpx_scans", registryKey: "httpx"},
	"shuffledns":       {table: "shuffledns_scans", registryKey: "shuffledns"},
	"shufflednscustom": {table: "shufflednscustom_scans", registryKey: "shuffledns"},
	"cewl":             {table: "cewl_scans", registryKey: "cewl", noDomainColumn: true},
	"gospider":         {table: "gospider_scans", registryKey: "gospider"},
	"subdomainizer":    {table: "subdomainizer_scans", registryKey: "subdomainizer"},
}

// discoveryScanToolKeys lists the tools these endpoints accept, sorted, for error messages.
func discoveryScanToolKeys() []string {
	keys := make([]string, 0, len(discoveryScanKinds))
	for k := range discoveryScanKinds {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// discoveryScanRunning reports whether a stored status means the runner is still working on the row.
// The runners write pending (created), running, and processing (gau reducing a large result).
func discoveryScanRunning(status string) bool {
	switch status {
	case "pending", "running", "processing":
		return true
	}
	return false
}

type discoveryScanRow struct {
	status string
	domain string
}

func loadDiscoveryScan(ctx context.Context, kind discoveryScanKind, scanID string) (discoveryScanRow, error) {
	domainExpr := "s.domain"
	if kind.noDomainColumn {
		domainExpr = "NULL"
	}
	q := fmt.Sprintf(`
		SELECT COALESCE(s.status, ''),
		       COALESCE(NULLIF(%s, ''), TRIM(LEADING '*.' FROM st.scope_target), '')
		FROM %s s
		LEFT JOIN scope_targets st ON st.id = s.scope_target_id
		WHERE s.scan_id = $1`, domainExpr, kind.table)
	var row discoveryScanRow
	err := dbPool.QueryRow(ctx, q, scanID).Scan(&row.status, &row.domain)
	return row, err
}

// discoveryScanFromRequest resolves and validates {tool} and {scan_id}. On failure it has already
// written the error response.
func discoveryScanFromRequest(w http.ResponseWriter, r *http.Request) (string, string, discoveryScanKind, bool) {
	vars := mux.Vars(r)
	tool, scanID := vars["tool"], vars["scan_id"]
	kind, ok := discoveryScanKinds[tool]
	if !ok {
		writeJSONError(w, http.StatusBadRequest, "unknown_tool", fmt.Sprintf(
			"%q is not a discovery scan tool. Known tools: %s. Metadata scans are cancelled with POST /metadata/{scan_id}/cancel.",
			tool, strings.Join(discoveryScanToolKeys(), ", ")))
		return "", "", kind, false
	}
	if _, err := uuid.Parse(scanID); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid_scan_id", "scan_id must be a UUID")
		return "", "", kind, false
	}
	return tool, scanID, kind, true
}

// CancelDiscoveryScan handles POST /scans/{tool}/{scan_id}/cancel.
func CancelDiscoveryScan(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	tool, scanID, kind, ok := discoveryScanFromRequest(w, r)
	if !ok {
		return
	}
	// Not the request context: a client that disconnects mid-cancel must not leave the row marked
	// cancelled with the tool still running.
	ctx, cancelCtx := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancelCtx()

	row, err := loadDiscoveryScan(ctx, kind, scanID)
	if errors.Is(err, pgx.ErrNoRows) {
		writeJSONError(w, http.StatusNotFound, "not_found", fmt.Sprintf("no %s scan with id %s", tool, scanID))
		return
	} else if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "internal_error", err.Error())
		return
	}
	if !discoveryScanRunning(row.status) {
		json.NewEncoder(w).Encode(map[string]interface{}{
			"tool": tool, "scan_id": scanID, "status": row.status, "cancelled": false,
			"message": fmt.Sprintf("This scan already finished (status %q), so there is nothing to cancel.", row.status),
		})
		return
	}

	// The status first, so the runner's final write cannot land after the kill and overwrite it.
	tag, err := dbPool.Exec(ctx, fmt.Sprintf(
		`UPDATE %s SET status = 'cancelled', error = 'Cancelled by operator' WHERE scan_id = $1 AND status IN ('pending', 'running', 'processing')`,
		kind.table), scanID)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "internal_error", err.Error())
		return
	}
	if tag.RowsAffected() == 0 {
		// It finished between the read and the update.
		latest, _ := loadDiscoveryScan(ctx, kind, scanID)
		json.NewEncoder(w).Encode(map[string]interface{}{
			"tool": tool, "scan_id": scanID, "status": latest.status, "cancelled": false,
			"message": fmt.Sprintf("This scan finished (status %q) before it could be cancelled.", latest.status),
		})
		return
	}

	killed, hasProcess, killErr := stopDiscoveryScanProcess(ctx, kind, scanID, row.domain)
	resp := map[string]interface{}{
		"tool": tool, "scan_id": scanID, "status": "cancelled", "cancelled": true, "killed_processes": killed,
	}
	switch {
	case !hasProcess:
		resp["message"] = fmt.Sprintf("Marked cancelled. %s runs in-process as an HTTP client and is not interrupted; "+
			"its result is discarded when it arrives.", tool)
	case killErr != nil:
		resp["kill_error"] = killErr.Error()
		resp["message"] = "Marked cancelled, but stopping the tool's process FAILED, so it may still be sending requests. " +
			"Check the tool's container."
		log.Printf("[WARN] Cancelled %s scan %s but could not stop its process: %v", tool, scanID, killErr)
	case killed == 0:
		resp["message"] = "Marked cancelled, but no running process matched this scan. It may have exited already, " +
			"or its command line carries neither the scan id nor the domain. Check the tool's container if in doubt."
	default:
		resp["message"] = fmt.Sprintf("Marked cancelled and stopped %d process(es). Results it had not stored are discarded.", killed)
	}
	log.Printf("[INFO] Cancelled %s scan %s (domain %q, processes stopped: %d)", tool, scanID, row.domain, killed)
	json.NewEncoder(w).Encode(resp)
}

// stopDiscoveryScanProcess stops the tool process working on one scan. Returns how many processes or
// containers were stopped, and whether the tool has a process at all (false for ctl and sublist3r).
//
// Retried, like killFfufForRun, because a cancel can arrive in the gap between the runner inserting
// the row and spawning the command, where one attempt finds nothing.
func stopDiscoveryScanProcess(ctx context.Context, kind discoveryScanKind, scanID, domain string) (int, bool, error) {
	if kind.registryKey == "" {
		return 0, false, nil
	}
	reg, ok := WildcardToolByKey(kind.registryKey)
	if !ok {
		return 0, true, fmt.Errorf("the wildcard registry has no %q entry, so where the tool runs is unknown", kind.registryKey)
	}
	for attempt := 0; attempt < 4; attempt++ {
		if attempt > 0 {
			time.Sleep(500 * time.Millisecond)
		}
		var n int
		var err error
		switch {
		case reg.Container != "":
			// The scan id first: httpx, shuffledns and cewl put it in their temp paths, so it names this
			// scan and nothing else. The domain is the fallback for tools whose argv carries only the
			// domain (subfinder, assetfinder, gospider, subdomainizer); it can also match a concurrent
			// scan of the same domain by the same tool, which is why it is only tried second.
			n, err = killMatchingInContainer(ctx, reg.Container, scanID)
			if err == nil && n == 0 && domain != "" {
				n, err = killMatchingInContainer(ctx, reg.Container, domain)
			}
		case reg.Image != "":
			if domain == "" {
				return 0, true, errors.New("no domain is recorded for this scan, so its ephemeral container cannot be identified")
			}
			n, err = removeEphemeralContainers(ctx, reg.Image, domain)
		default:
			return 0, true, fmt.Errorf("registry entry %q names neither a container nor an image", kind.registryKey)
		}
		if err != nil {
			return 0, true, err
		}
		if n > 0 {
			return n, true, nil
		}
	}
	return 0, true, nil
}

// discoveryKillScript TERMs every process in the container whose argv contains $1, skipping its own
// shell (whose argv contains $1 too), and prints how many it signalled.
//
// /proc is walked by hand because the cewl and subdomainizer images ship neither pkill nor ps
// (killX8InContainer has the same constraint). /proc/<pid>/cmdline separates arguments with NULs, so
// grep -F can only match within one argument and a marker can never straddle two. Each grep runs as
// a new process for an earlier pid, so the loop never reaches a grep that is still alive.
const discoveryKillScript = `n=0
for p in /proc/[0-9]*; do
  pid=${p##*/}
  [ "$pid" = "$$" ] && continue
  if grep -Fqa -- "$1" "$p/cmdline" 2>/dev/null; then
    kill -TERM "$pid" 2>/dev/null && n=$((n+1))
  fi
done
echo "$n"`

func killMatchingInContainer(ctx context.Context, container, marker string) (int, error) {
	if strings.TrimSpace(marker) == "" {
		return 0, nil
	}
	kctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	out, err := exec.CommandContext(kctx, "docker", "exec", container, "sh", "-c", discoveryKillScript, "_", marker).Output()
	if err != nil {
		return 0, fmt.Errorf("docker exec %s: %w", container, err)
	}
	return parseKillCount(string(out))
}

func parseKillCount(out string) (int, error) {
	n, err := strconv.Atoi(strings.TrimSpace(out))
	if err != nil {
		return 0, fmt.Errorf("unexpected output from the kill script: %q", strings.TrimSpace(out))
	}
	return n, nil
}

// removeEphemeralContainers removes running containers of image whose command line contains marker.
// amass and gau run as `docker run --rm` with no --name, so the image and the domain in the command
// are what identify them. Removing the container makes the runner's blocked `docker run` return.
func removeEphemeralContainers(ctx context.Context, image, marker string) (int, error) {
	kctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	out, err := exec.CommandContext(kctx, "docker", "ps", "--no-trunc", "--format", "{{.ID}}\t{{.Image}}\t{{.Command}}").Output()
	if err != nil {
		return 0, fmt.Errorf("docker ps: %w", err)
	}
	removed := 0
	for _, id := range matchEphemeralContainers(string(out), image, marker) {
		if err := exec.CommandContext(kctx, "docker", "rm", "-f", id).Run(); err != nil {
			return removed, fmt.Errorf("docker rm -f %s: %w", id, err)
		}
		removed++
	}
	return removed, nil
}

// matchEphemeralContainers picks container ids out of `docker ps --format "{{.ID}}\t{{.Image}}\t{{.Command}}"`
// output: same image repository, and marker in the command.
func matchEphemeralContainers(psOutput, image, marker string) []string {
	want := imageRepository(image)
	var ids []string
	for _, line := range strings.Split(psOutput, "\n") {
		parts := strings.SplitN(strings.TrimSpace(line), "\t", 3)
		if len(parts) != 3 {
			continue
		}
		if imageRepository(parts[1]) == want && strings.Contains(parts[2], marker) {
			ids = append(ids, parts[0])
		}
	}
	return ids
}

// imageRepository strips the tag and digest from an image reference, so the reference the runner
// starts with and the one docker ps prints compare equal:
// "caffix/amass:v4.2.0@sha256:..." and "caffix/amass:v4.2.0" both become "caffix/amass". A colon
// before the last slash is a registry port, not a tag, and is kept.
func imageRepository(ref string) string {
	if i := strings.Index(ref, "@"); i >= 0 {
		ref = ref[:i]
	}
	if i := strings.LastIndex(ref, ":"); i > strings.LastIndex(ref, "/") {
		ref = ref[:i]
	}
	return ref
}

// DeleteDiscoveryScan handles DELETE /scans/{tool}/{scan_id}: removes one finished run and its stored
// output, so the next subdomain merge cannot pick it up. A run still in flight is refused; cancel it
// first, or its runner would write a result into a row that no longer exists and look like it vanished.
func DeleteDiscoveryScan(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	tool, scanID, kind, ok := discoveryScanFromRequest(w, r)
	if !ok {
		return
	}
	ctx, cancelCtx := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancelCtx()

	row, err := loadDiscoveryScan(ctx, kind, scanID)
	if errors.Is(err, pgx.ErrNoRows) {
		writeJSONError(w, http.StatusNotFound, "not_found", fmt.Sprintf("no %s scan with id %s", tool, scanID))
		return
	} else if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "internal_error", err.Error())
		return
	}
	if discoveryScanRunning(row.status) {
		writeJSONError(w, http.StatusConflict, "scan_running", fmt.Sprintf(
			"This %s scan is still running (status %q). Cancel it first with POST /scans/%s/%s/cancel, then delete it.",
			tool, row.status, tool, scanID))
		return
	}

	tx, err := dbPool.Begin(ctx)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "internal_error", err.Error())
		return
	}
	defer tx.Rollback(ctx)

	childRows := int64(0)
	for _, child := range kind.children {
		tag, err := tx.Exec(ctx, fmt.Sprintf(`DELETE FROM %s WHERE scan_id = $1`, child), scanID)
		if err != nil {
			writeJSONError(w, http.StatusInternalServerError, "internal_error", fmt.Sprintf("deleting %s rows: %v", child, err))
			return
		}
		childRows += tag.RowsAffected()
	}
	// The running check again, inside the transaction, in case a cancel was undone or a row was reused.
	tag, err := tx.Exec(ctx, fmt.Sprintf(
		`DELETE FROM %s WHERE scan_id = $1 AND status NOT IN ('pending', 'running', 'processing')`, kind.table), scanID)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "internal_error", err.Error())
		return
	}
	if tag.RowsAffected() == 0 {
		writeJSONError(w, http.StatusConflict, "scan_changed", "The scan changed state while it was being deleted; read it again and retry.")
		return
	}
	if err := tx.Commit(ctx); err != nil {
		writeJSONError(w, http.StatusInternalServerError, "internal_error", err.Error())
		return
	}

	log.Printf("[INFO] Deleted %s scan %s (status %q, %d child rows)", tool, scanID, row.status, childRows)
	json.NewEncoder(w).Encode(map[string]interface{}{
		"tool": tool, "scan_id": scanID, "deleted": true, "previous_status": row.status, "deleted_child_rows": childRows,
		"message": "Deleted. The merged subdomain list is a snapshot, so run the subdomain merge again " +
			"(consolidate subdomains) to drop this run's hosts from it.",
	})
}
