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
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/gorilla/mux"
	"github.com/jackc/pgx/v5"
)

// Stopping a discovery scan, and removing one.
//
// Every Wildcard discovery tool (amass, the passive scrapers, httpx, the brute forcers, the JS link
// tools) starts a goroutine that runs one long command, or one command per URL, and writes the scan
// row when it returns. Before this file there was no way to stop a scan short of killing its process
// by hand, and no way to drop a run's stored output short of deleting the row in psql. Both were
// needed on a real engagement: a subfinder run returned 12,679 hosts nobody wanted merged, and an
// httpx run probing 31 ports per host had to be stopped with docker exec pkill.
//
// EVERY RUN IS TAGGED WITH ITS SCAN ID, and stopping matches the tag exactly. A tool in a long-lived
// container is started with `docker exec -e ARS0N_SCAN_ID=<id>`, and the environment is inherited,
// so massdns under shuffledns carries it too. amass and gau, which start an ephemeral container, get
// `docker run --label ars0n.scan_id=<id>`. Matching a domain or an argv substring instead was tried
// and rejected in review: a domain is a substring of other targets' domains, the shuffledns variants
// share one, and `docker ps` lists every container on the host, including company-workflow amass runs
// and URL-workflow gau runs for the same names.
//
// Cancel does four things:
//
//  1. Marks the row 'cancelled'. Every Update*ScanStatus that writes one of these tables carries
//     AND status IS DISTINCT FROM 'cancelled', so the killed runner's 'error' write, or an in-process
//     tool's late 'success', cannot undo it. TestDiscoveryStatusUpdatesKeepCancelled enforces that.
//  2. Stops whatever process carries the tag, where it runs: by walking /proc inside the tool's
//     container (cewl and subdomainizer ship no pkill), or by removing the labelled container.
//  3. Leaves a reaper running while the runner goroutine is alive, because a runner can be between
//     two commands, or still pulling an image, when the cancel lands. Runners also check
//     discoveryScanCancelled before every spawn and every loop pass, so they stop starting new work.
//  4. Reports how many processes it stopped immediately. Zero is reported as zero, never as success.
//
// ctl and sublist3r run in-process as HTTP clients and finish in seconds to about a minute. They are
// marked cancelled and their late result is discarded; there is no process to signal.
//
// Delete refuses a run whose runner is still alive, so nothing can write rows for a scan id after its
// row is gone (amass's parser writes subdomains, dns_records and ips with no foreign key).

const (
	discoveryScanEnvVar = "ARS0N_SCAN_ID"
	discoveryScanLabel  = "ars0n.scan_id"
)

// discoveryScanKind is what this file needs to know about one tool.
type discoveryScanKind struct {
	// table is the scan table the runner writes. Fixed here, never taken from a request, which is
	// what makes the Sprintf'd table names below safe.
	table string

	// registryKey names the wildcard registry entry (wildcardOptions.go) that records where the tool
	// runs: a long-lived Container or an ephemeral Image. Empty for the in-process tools.
	registryKey string

	// children are tables that hold this run's rows by scan_id WITHOUT a cascading foreign key, so
	// deleting the scan row alone would leave them behind. Only amass has any; its cloud_domains and
	// service_providers rows cascade and are not listed.
	children []string
}

// discoveryScanKinds keys match the MCP run_scan tool names, plus shufflednscustom (the CeWL-wordlist
// ShuffleDNS run, which has its own table and runs in the shuffledns container).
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
	"cewl":             {table: "cewl_scans", registryKey: "cewl"},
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

// tagDiscoveryDockerArgs adds the scan id tag to a docker command line, after its subcommand: `exec`
// gets -e ARS0N_SCAN_ID=<id>; `run` gets the label and the variable. args may start with "docker" or
// with the subcommand itself, which are the two shapes the runners build. Anything else, or an empty
// scan id, is returned unchanged.
func tagDiscoveryDockerArgs(args []string, scanID string) []string {
	if scanID == "" {
		return args
	}
	at := 0
	if len(args) > 0 && args[0] == "docker" {
		at = 1
	}
	if len(args) <= at {
		return args
	}
	var tag []string
	switch args[at] {
	case "exec":
		tag = []string{"-e", discoveryScanEnvVar + "=" + scanID}
	case "run":
		tag = []string{"--label", discoveryScanLabel + "=" + scanID, "-e", discoveryScanEnvVar + "=" + scanID}
	default:
		return args
	}
	out := make([]string, 0, len(args)+len(tag))
	out = append(out, args[:at+1]...)
	out = append(out, tag...)
	return append(out, args[at+1:]...)
}

// The runner registry: which scans have a live runner goroutine in THIS process. Used to keep a
// reaper going while a cancelled runner is still alive, and to refuse deleting a run that something
// may still write for. Nothing persists it, and nothing needs to: after an API restart there are no
// runners, and the startup sweep resolves rows left pending or running.
//
// REFERENCE COUNTED, because one scan id can have several live runners: RunCeWLScansForUrls starts one
// ExecuteAndParseCeWLScan goroutine per URL under the same id. A plain set would be cleared by the
// first of them to finish, and a delete would then be allowed while the others were still writing.
type discoveryRunnerEntry struct {
	live int
	done chan struct{} // closed when the last runner for the id returns
}

var (
	discoveryRunnersMu sync.Mutex
	discoveryRunners   = map[string]*discoveryRunnerEntry{}
)

// trackDiscoveryRunner records a live runner for scanID and returns the function that clears it.
// Every discovery runner calls it first: defer trackDiscoveryRunner(scanID)().
func trackDiscoveryRunner(scanID string) func() {
	discoveryRunnersMu.Lock()
	e := discoveryRunners[scanID]
	if e == nil {
		e = &discoveryRunnerEntry{done: make(chan struct{})}
		discoveryRunners[scanID] = e
	}
	e.live++
	discoveryRunnersMu.Unlock()

	var once sync.Once
	return func() {
		once.Do(func() {
			discoveryRunnersMu.Lock()
			defer discoveryRunnersMu.Unlock()
			e.live--
			if e.live == 0 {
				delete(discoveryRunners, scanID)
				close(e.done)
			}
		})
	}
}

func discoveryRunnerAlive(scanID string) bool {
	discoveryRunnersMu.Lock()
	defer discoveryRunnersMu.Unlock()
	_, ok := discoveryRunners[scanID]
	return ok
}

// discoveryRunnerDone returns the channel closed when the scan's last runner returns, or false if no
// runner is alive.
func discoveryRunnerDone(scanID string) (<-chan struct{}, bool) {
	discoveryRunnersMu.Lock()
	defer discoveryRunnersMu.Unlock()
	e, ok := discoveryRunners[scanID]
	if !ok {
		return nil, false
	}
	return e.done, true
}

// discoveryScanCancelled reports whether the operator has cancelled this scan. Runners call it before
// every spawn and every loop pass. Read from the row, not from memory, so a cancel that lands before
// the runner goroutine has even registered is still seen.
func discoveryScanCancelled(tool, scanID string) bool {
	kind, ok := discoveryScanKinds[tool]
	if !ok || scanID == "" {
		return false
	}
	var cancelled bool
	err := dbPool.QueryRow(context.Background(), fmt.Sprintf(
		`SELECT status = 'cancelled' FROM %s WHERE scan_id = $1`, kind.table), scanID).Scan(&cancelled)
	if err != nil {
		return false
	}
	if cancelled {
		log.Printf("[INFO] %s scan %s was cancelled; stopping before the next step", tool, scanID)
	}
	return cancelled
}

type discoveryScanRow struct {
	status string
	domain string
}

func loadDiscoveryScan(ctx context.Context, kind discoveryScanKind, scanID string) (discoveryScanRow, error) {
	// cewl_scans has no domain column; the scope target's own domain stands in for it. The domain is
	// only reported, never used to find a process.
	domainExpr := "s.domain"
	if kind.table == "cewl_scans" {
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
	// Already cancelled: stop its processes again rather than answering "finished", so a cancel whose
	// stop failed (kill_error) can be retried.
	if row.status == "cancelled" && kind.registryKey != "" {
		killed, killErr := stopDiscoveryScanProcesses(ctx, kind, scanID)
		alive := discoveryRunnerAlive(scanID)
		if alive {
			go reapDiscoveryScan(kind, scanID)
		}
		resp := map[string]interface{}{
			"tool": tool, "scan_id": scanID, "status": "cancelled", "cancelled": true,
			"killed_processes": killed, "runner_still_alive": alive,
			"message": fmt.Sprintf("Already cancelled; stopped %d more process(es) carrying its tag.", killed),
		}
		if killErr != nil {
			resp["kill_error"] = killErr.Error()
			resp["message"] = "Already cancelled, but stopping its processes FAILED again. Check the tool's container."
		}
		json.NewEncoder(w).Encode(resp)
		return
	}
	if !discoveryScanRunning(row.status) {
		json.NewEncoder(w).Encode(map[string]interface{}{
			"tool": tool, "scan_id": scanID, "status": row.status, "cancelled": false,
			"message": fmt.Sprintf("This scan already finished (status %q), so there is nothing to cancel.", row.status),
		})
		return
	}

	// The status first: the runner checks it before every spawn, and the guarded status writes stop
	// the killed runner's 'error' from landing over it.
	tag, err := dbPool.Exec(ctx, fmt.Sprintf(
		`UPDATE %s SET status = 'cancelled', error = 'Cancelled by operator' WHERE scan_id = $1 AND status IN ('pending', 'running', 'processing')`,
		kind.table), scanID)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "internal_error", err.Error())
		return
	}
	if tag.RowsAffected() == 0 {
		latest, _ := loadDiscoveryScan(ctx, kind, scanID)
		json.NewEncoder(w).Encode(map[string]interface{}{
			"tool": tool, "scan_id": scanID, "status": latest.status, "cancelled": false,
			"message": fmt.Sprintf("This scan finished (status %q) before it could be cancelled.", latest.status),
		})
		return
	}

	resp := map[string]interface{}{"tool": tool, "scan_id": scanID, "status": "cancelled", "cancelled": true}
	if kind.registryKey == "" {
		resp["killed_processes"] = 0
		resp["message"] = fmt.Sprintf("Marked cancelled. %s runs in-process as an HTTP client and is not interrupted; "+
			"its result is discarded when it arrives.", tool)
		json.NewEncoder(w).Encode(resp)
		return
	}

	killed, killErr := stopDiscoveryScanProcesses(ctx, kind, scanID)
	alive := discoveryRunnerAlive(scanID)
	if alive {
		go reapDiscoveryScan(kind, scanID)
	}
	resp["killed_processes"] = killed
	resp["runner_still_alive"] = alive
	switch {
	case killErr != nil:
		resp["kill_error"] = killErr.Error()
		resp["message"] = "Marked cancelled, but stopping the tool's process FAILED, so it may still be sending requests. " +
			"Check the tool's container."
		log.Printf("[WARN] Cancelled %s scan %s but could not stop its process: %v", tool, scanID, killErr)
	case killed > 0:
		resp["message"] = fmt.Sprintf("Marked cancelled and stopped %d process(es). Results it had not stored are discarded.", killed)
	case alive:
		resp["message"] = "Marked cancelled. No tagged process was running at this instant (the runner may be between " +
			"commands or still pulling its image); it will not start another, and anything it does start is stopped."
	default:
		resp["message"] = "Marked cancelled. No runner or tagged process was found: it had already exited, or it was started " +
			"by an older build that did not tag its processes."
	}
	log.Printf("[INFO] Cancelled %s scan %s (domain %q, processes stopped: %d, runner alive: %v)", tool, scanID, row.domain, killed, alive)
	json.NewEncoder(w).Encode(resp)
}

// stopDiscoveryScanProcesses stops every process or container tagged with scanID, retrying briefly
// because a cancel can land between the runner inserting the row and spawning its command.
func stopDiscoveryScanProcesses(ctx context.Context, kind discoveryScanKind, scanID string) (int, error) {
	total := 0
	for attempt := 0; attempt < 4; attempt++ {
		if attempt > 0 {
			time.Sleep(500 * time.Millisecond)
		}
		n, err := stopTaggedOnce(ctx, kind, scanID)
		if err != nil {
			return total, err
		}
		total += n
		if total > 0 {
			return total, nil
		}
	}
	return total, nil
}

// reapDiscoveryScan keeps stopping tagged processes while the cancelled scan's runner is alive, so a
// command the runner starts after the cancel (the next URL of a loop, an image pull that finishes
// late) does not run to completion. Bounded, so a runner wedged forever cannot pin a goroutine forever.
func reapDiscoveryScan(kind discoveryScanKind, scanID string) {
	done, ok := discoveryRunnerDone(scanID)
	if !ok {
		return
	}
	deadline := time.After(30 * time.Minute)
	tick := time.NewTicker(2 * time.Second)
	defer tick.Stop()
	for {
		select {
		case <-done:
			return
		case <-deadline:
			log.Printf("[WARN] Stopped reaping cancelled scan %s after 30 minutes; its runner is still alive", scanID)
			return
		case <-tick.C:
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			if n, err := stopTaggedOnce(ctx, kind, scanID); err != nil {
				log.Printf("[WARN] Reaping cancelled scan %s: %v", scanID, err)
			} else if n > 0 {
				log.Printf("[INFO] Reaped %d process(es) started after scan %s was cancelled", n, scanID)
			}
			cancel()
		}
	}
}

func stopTaggedOnce(ctx context.Context, kind discoveryScanKind, scanID string) (int, error) {
	reg, ok := WildcardToolByKey(kind.registryKey)
	if !ok {
		return 0, fmt.Errorf("the wildcard registry has no %q entry, so where the tool runs is unknown", kind.registryKey)
	}
	switch {
	case reg.Container != "":
		return killTaggedInContainer(ctx, reg.Container, scanID)
	case reg.Image != "":
		return removeLabelledContainers(ctx, scanID)
	}
	return 0, fmt.Errorf("registry entry %q names neither a container nor an image", kind.registryKey)
}

// discoveryKillScript TERMs every process in the container whose environment holds exactly the entry
// $1 (ARS0N_SCAN_ID=<id>), and prints how many it signalled.
//
// /proc is walked by hand because the cewl and subdomainizer images ship neither pkill nor ps
// (killX8InContainer has the same constraint). environ separates entries with NULs; tr turns them into
// lines so grep -x can demand a whole-entry match, which a scan id that is a prefix of another cannot
// satisfy. The script's own docker exec carries no ARS0N_SCAN_ID, so neither it nor its children can
// match, and two cancels running at once cannot stop each other.
const discoveryKillScript = `n=0
for p in /proc/[0-9]*; do
  pid=${p##*/}
  [ "$pid" = "$$" ] && continue
  if tr '\0' '\n' < "$p/environ" 2>/dev/null | grep -Fxq -- "$1"; then
    kill -TERM "$pid" 2>/dev/null && n=$((n+1))
  fi
done
echo "$n"`

func killTaggedInContainer(ctx context.Context, container, scanID string) (int, error) {
	kctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	out, err := exec.CommandContext(kctx, "docker", "exec", container,
		"sh", "-c", discoveryKillScript, "_", discoveryScanEnvVar+"="+scanID).Output()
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

// removeLabelledContainers removes the running containers labelled with this scan id. Only a runner
// that tagged its `docker run` can carry the label, so nothing else on the host can match. Removing
// the container makes the runner's blocked `docker run` return.
func removeLabelledContainers(ctx context.Context, scanID string) (int, error) {
	kctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	out, err := exec.CommandContext(kctx, "docker", "ps", "-q", "--filter", "label="+discoveryScanLabel+"="+scanID).Output()
	if err != nil {
		return 0, fmt.Errorf("docker ps: %w", err)
	}
	removed := 0
	for _, id := range strings.Fields(string(out)) {
		if err := exec.CommandContext(kctx, "docker", "rm", "-f", id).Run(); err != nil {
			return removed, fmt.Errorf("docker rm -f %s: %w", id, err)
		}
		removed++
	}
	return removed, nil
}

// DeleteDiscoveryScan handles DELETE /scans/{tool}/{scan_id}: removes one finished run and its stored
// output, so the next subdomain merge cannot pick it up. Refused while the run is in flight, and while
// its runner is still alive after a cancel, because the runner could still write rows for this id.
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
	if discoveryRunnerAlive(scanID) {
		writeJSONError(w, http.StatusConflict, "runner_alive",
			"This scan's runner is still active and could still write rows for it. A cancelled run normally "+
				"finishes shutting down within seconds; a CeWL run stays active through its chained ShuffleDNS "+
				"brute force, which can take hours, so cancel that shufflednscustom scan to end it. Retry afterwards.")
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
