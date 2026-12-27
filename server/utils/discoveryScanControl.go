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

// Discovery scan tagging, process kill primitives, and DELETE /scans/{tool}/{scan_id}.
//
// Stopping scans moved to the unified scan registry and CancelScanHandler in scanKinds.go,
// scanRuns.go, and scanCancel.go. This file keeps discoveryScanKinds (the allowlist for
// DELETE /scans/{tool}/{scan_id}, mirrored by MCP DISCOVERY_SCAN_TOOLS), the docker tagging
// and /proc kill helpers used by every containerized scan kind, and DeleteDiscoveryScan.

const (
	discoveryScanEnvVar = "ARS0N_SCAN_ID"
	discoveryScanLabel  = "ars0n.scan_id"
)

// discoveryScanKind is what DELETE /scans/{tool}/{scan_id} needs to know about one Wildcard discovery tool.
type discoveryScanKind struct {
	table       string
	registryKey string
	children    []string
}

// discoveryScanKinds keys match the MCP DISCOVERY_SCAN_TOOLS list (the 12 deletable Wildcard kinds).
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

func discoveryScanToolKeys() []string {
	keys := make([]string, 0, len(discoveryScanKinds))
	for k := range discoveryScanKinds {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func discoveryScanRunning(status string) bool {
	switch status {
	case "pending", "running", "processing":
		return true
	}
	return false
}

// tagDiscoveryDockerArgs adds the scan id tag to a docker command line, after its subcommand: `exec`
// gets -e ARS0N_SCAN_ID=<id>; `run` gets the label and the variable.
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

// discoveryScanCancelled is a thin wrapper over ScanStopped kept for compatibility with callers
// checking only the DB status without a run context.
func discoveryScanCancelled(tool, scanID string) bool {
	return ScanStopped(context.Background(), tool, scanID)
}

type discoveryScanRow struct {
	status string
	domain string
}

func loadDiscoveryScan(ctx context.Context, kind discoveryScanKind, scanID string) (discoveryScanRow, error) {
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

func discoveryScanFromRequest(w http.ResponseWriter, r *http.Request) (string, string, discoveryScanKind, bool) {
	vars := mux.Vars(r)
	tool, scanID := vars["tool"], vars["scan_id"]
	kind, ok := discoveryScanKinds[tool]
	if !ok {
		writeJSONError(w, http.StatusBadRequest, "unknown_tool", fmt.Sprintf(
			"%q is not a deletable discovery scan tool. Known tools: %s.",
			tool, strings.Join(discoveryScanToolKeys(), ", ")))
		return "", "", kind, false
	}
	if _, err := uuid.Parse(scanID); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid_scan_id", "scan_id must be a UUID")
		return "", "", kind, false
	}
	return tool, scanID, kind, true
}

// discoveryKillScript TERMs every process in the container whose environment holds exactly the entry
// $1 (such as ARS0N_SCAN_ID=<id>), and prints how many it signalled.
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
	return killInContainerByEnv(ctx, container, discoveryScanEnvVar+"="+scanID)
}

func killInContainerByEnv(ctx context.Context, container, entry string) (int, error) {
	kctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	out, err := exec.CommandContext(kctx, "docker", "exec", container,
		"sh", "-c", discoveryKillScript, "_", entry).Output()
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

// removeLabelledContainers removes running ephemeral containers labelled with ars0n.scan_id=scanID.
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
// its runner is still alive after a cancel.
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
	if ScanRunAlive(scanID) {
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
