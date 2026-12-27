package utils

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
)

const (
	activityHistoryDefaultLimit = 50
	activityHistoryMaxLimit     = 200
)

// ActivityHistoryResponse is the JSON payload returned by GET /activity/history.
type ActivityHistoryResponse struct {
	ServerTime string         `json:"server_time"`
	Items      []ActivityItem `json:"items"`
	// NextCursor is empty on the last page.
	NextCursor string `json:"next_cursor"`
	// Total and Tools describe every run the filters match, and are only counted for the first page.
	Total *int                  `json:"total,omitempty"`
	Tools []ActivityHistoryTool `json:"tools,omitempty"`
}

// ActivityHistoryTool is one entry of the tool filter.
type ActivityHistoryTool struct {
	Key   string `json:"key"`
	Label string `json:"label"`
	Count int    `json:"count"`
}

// activityHistoryArm is the light version of activityArmForKind: only what sorting and filtering
// need, so finding a page never reads scan results.
func activityHistoryArm(k ScanKind) string {
	if k.Key == "waf_probe_run" {
		return fmt.Sprintf(`SELECT 'waf_probe_run'::text AS kind, ''::text AS tool, t.run_id::text AS run_id,
			(array_agg(t.scope_target_id))[1] AS scope_target_id,
			CASE
				WHEN BOOL_OR(t.status IN (%s)) THEN 'aborted'
				WHEN BOOL_OR(t.status IN (%s)) AND BOOL_OR(t.status IN (%s)) THEN 'partial'
				WHEN BOOL_OR(t.status IN (%s)) THEN 'error'
				ELSE 'success'
			END::text AS raw_status,
			COALESCE(MAX(t.finished_at), MIN(t.created_at)::timestamptz) AS sort_at,
			FALSE AS cancel_requested, FALSE AS restarted, NULL::uuid AS auto_scan_session_id
		FROM waf_probe_scans t WHERE t.run_id IS NOT NULL GROUP BY t.run_id
		HAVING NOT BOOL_OR(t.status IN (%s))`,
			activityCancelledListSQL,
			activityFailedListSQL, activitySuccessListSQL,
			activityFailedListSQL,
			activityLiveStatusListSQL,
		)
	}
	tool := "''"
	if k.Key == "vector_scan" {
		tool = "COALESCE(t.tool, '')"
	}
	autoScanCol := "NULL::uuid"
	if k.AutoScanColumn != "" {
		autoScanCol = "t." + k.AutoScanColumn
	}
	extra := ""
	if k.Key == "waf_probe" {
		extra = " AND t.run_id IS NULL"
	}
	return fmt.Sprintf(`SELECT '%s'::text AS kind, %s::text AS tool, t.%s::text AS run_id, t.%s AS scope_target_id,
		COALESCE(t.%s::text, '') AS raw_status,
		COALESCE(t.finished_at, (t.%s)::timestamptz) AS sort_at,
		(%s)::boolean AS cancel_requested,
		(LEFT(COALESCE(t.%s, ''), 60) LIKE '%s%%') AS restarted,
		%s AS auto_scan_session_id
	FROM %s t WHERE COALESCE(t.%s::text, '') NOT IN (%s, 'approved')%s`,
		k.Key, tool, k.idCol(), k.targetCol(),
		k.statusCol(),
		k.startedAtCol(),
		k.cancelRequestedSQL(),
		k.errorCol(), activityRestartPrefix,
		autoScanCol,
		k.Table, k.statusCol(), activityLiveStatusListSQL, extra,
	)
}

// activityHistoryFrom is every finished run with the state GET /activity would give it. It mirrors
// activityState; TestActivityHistoryStatesMatchActivityState holds the two together.
func activityHistoryFrom() string {
	arms := make([]string, 0, len(scanKindOrdered))
	for _, k := range scanKindOrdered {
		if k.MemoryOnly || k.Table == "" || k.Key == "ffuf" || k.Key == "scan_approval" {
			continue
		}
		arms = append(arms, activityHistoryArm(k))
	}
	return fmt.Sprintf(`(
	SELECT u.kind, u.tool, u.run_id, u.scope_target_id, u.sort_at,
		CASE
			WHEN LOWER(u.raw_status) IN (%s) THEN CASE
				WHEN u.kind = 'vector_scan' AND u.cancel_requested THEN 'cancelled'
				WHEN m.stop_reason = 'run_time_limit' THEN 'partial'
				ELSE 'completed' END
			WHEN LOWER(u.raw_status) IN (%s) THEN 'cancelled'
			WHEN LOWER(u.raw_status) = 'partial' THEN 'partial'
			WHEN LOWER(u.raw_status) = 'interrupted' OR u.restarted THEN 'interrupted'
			ELSE 'failed'
		END AS state,
		CASE
			WHEN u.auto_scan_session_id IS NOT NULL THEN 'auto_scan'
			ELSE COALESCE(NULLIF(m.started_via, ''), 'unknown')
		END AS via
	FROM (
%s
	) u
	LEFT JOIN scan_run_meta m ON m.kind = u.kind AND m.run_id = u.run_id
) h`, activitySuccessListSQL, activityCancelledListSQL, strings.Join(arms, "\nUNION ALL\n"))
}

var activityHistoryFromSQL = sync.OnceValue(activityHistoryFrom)

type activityHistoryFilter struct {
	targetID string
	tool     string // a scan kind, or "vector_scan:<tool>"
	state    string
	via      string
	beforeAt time.Time
	beforeID string
}

type activityHistoryRef struct {
	kind, tool, runID, targetID, state, via string
	at                                      time.Time
}

func (f activityHistoryFilter) matches(r activityHistoryRef) bool {
	tool := r.kind
	if r.tool != "" {
		tool += ":" + r.tool
	}
	switch {
	case f.targetID != "" && r.targetID != f.targetID,
		f.tool != "" && tool != f.tool,
		f.state != "" && r.state != f.state,
		f.via != "" && r.via != f.via:
		return false
	}
	return f.beforeAt.IsZero() || r.at.Before(f.beforeAt) || (r.at.Equal(f.beforeAt) && r.runID < f.beforeID)
}

func encodeActivityCursor(r activityHistoryRef) string {
	return strconv.FormatInt(r.at.UnixMicro(), 10) + "_" + r.runID
}

func decodeActivityCursor(s string) (time.Time, string, bool) {
	us, id, ok := strings.Cut(s, "_")
	n, err := strconv.ParseInt(us, 10, 64)
	if !ok || err != nil || id == "" || len(id) > 64 {
		return time.Time{}, "", false
	}
	return time.UnixMicro(n).UTC(), id, true
}

var activityHistoryStates = map[string]bool{"completed": true, "partial": true, "failed": true, "cancelled": true, "interrupted": true}
var activityHistoryVias = map[string]bool{"browser": true, "mcp": true, "api": true, "extension": true, "auto_scan": true, "unknown": true}

// GetActivityHistory answers GET /activity/history: every finished run the caller may see, newest
// first. Filters: scope_target_id, tool, state, via. Paging: limit and the cursor of the last answer.
func GetActivityHistory(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	ctx := r.Context()
	user := AuthUserFromContext(ctx)
	if user == nil {
		WriteError(w, http.StatusUnauthorized, "unauthenticated", "Authentication required")
		return
	}

	q := r.URL.Query()
	f := activityHistoryFilter{
		targetID: strings.TrimSpace(q.Get("scope_target_id")),
		tool:     strings.TrimSpace(q.Get("tool")),
		state:    strings.TrimSpace(q.Get("state")),
		via:      strings.TrimSpace(q.Get("via")),
	}
	if f.targetID != "" {
		id, err := uuid.Parse(f.targetID)
		if err != nil {
			WriteError(w, http.StatusBadRequest, "invalid_scope_target_id", "scope_target_id must be a valid UUID")
			return
		}
		f.targetID = id.String()
	}
	if f.state != "" && !activityHistoryStates[f.state] {
		WriteError(w, http.StatusBadRequest, "invalid_state", "state must be completed, partial, failed, cancelled or interrupted")
		return
	}
	if f.via != "" && !activityHistoryVias[f.via] {
		WriteError(w, http.StatusBadRequest, "invalid_via", "via must be browser, mcp, api, extension, auto_scan or unknown")
		return
	}
	firstPage := true
	if c := strings.TrimSpace(q.Get("cursor")); c != "" {
		at, id, ok := decodeActivityCursor(c)
		if !ok {
			WriteError(w, http.StatusBadRequest, "invalid_cursor", "cursor must be the next_cursor of an earlier answer")
			return
		}
		f.beforeAt, f.beforeID, firstPage = at, id, false
	}
	limit := activityHistoryDefaultLimit
	if n, err := strconv.Atoi(strings.TrimSpace(q.Get("limit"))); err == nil && n > 0 {
		limit = min(n, activityHistoryMaxLimit)
	}

	allowedSet, err := AccessibleScopeTargetIDSet(ctx, user)
	if err != nil {
		log.Printf("[WARN] GET /activity/history ACL lookup failed: %v", err)
		WriteError(w, http.StatusInternalServerError, "db_error", "Failed checking target access")
		return
	}

	refs, err := queryActivityHistoryRefs(ctx, f, allowedSet, limit+1)
	if err != nil {
		log.Printf("[ERROR] GET /activity/history query failed: %v", err)
		WriteError(w, http.StatusInternalServerError, "db_error", "Failed loading activity history")
		return
	}

	// Detected flow runs live in memory only, so they are merged into the page they belong on.
	memRows := map[string]activityRawRow{}
	for _, row := range enrichMemoryActivityRows(ctx, detectedFlowRuns.activityItems(365*24*time.Hour, f.targetID)) {
		if row.FinishedAt == nil || (allowedSet != nil && !allowedSet[row.ScopeTargetID]) {
			continue
		}
		via := row.StartedVia
		if via == "" {
			via = "unknown"
		}
		ref := activityHistoryRef{
			kind: row.Kind, runID: row.RunID, targetID: row.ScopeTargetID, via: via, at: row.FinishedAt.Truncate(time.Microsecond),
			state: activityState(activityStateInput{Kind: row.Kind, RawStatus: row.RawStatus, Error: row.Error, StopReason: row.StopReason}).State,
		}
		if activityHistoryStates[ref.state] && f.matches(ref) {
			memRows[row.RunID] = row
			refs = append(refs, ref)
		}
	}
	sort.SliceStable(refs, func(i, j int) bool {
		if !refs[i].at.Equal(refs[j].at) {
			return refs[i].at.After(refs[j].at)
		}
		return refs[i].runID > refs[j].runID
	})

	resp := ActivityHistoryResponse{ServerTime: time.Now().UTC().Format(time.RFC3339Nano), Items: []ActivityItem{}}
	if len(refs) > limit {
		refs = refs[:limit]
		resp.NextCursor = encodeActivityCursor(refs[limit-1])
	}

	rowsByRun, err := loadActivityHistoryRows(ctx, refs)
	if err != nil {
		log.Printf("[ERROR] GET /activity/history details failed: %v", err)
		WriteError(w, http.StatusInternalServerError, "db_error", "Failed loading activity history")
		return
	}
	now := time.Now().UTC()
	neverWritable := func(string) bool { return false } // a finished run has nothing to cancel
	for _, ref := range refs {
		row, ok := rowsByRun[ref.kind+":"+ref.runID]
		if !ok {
			if row, ok = memRows[ref.runID]; !ok {
				continue // deleted between the two queries
			}
		}
		kind, ok := ScanKindByKey(ref.kind)
		if !ok {
			continue
		}
		item, _ := buildActivityItem(ctx, now, user, kind, row, false, neverWritable)
		if item.FinishedAt == nil {
			// Runs from before finish times were stored. Their start is the best known time.
			t := ref.at.Format(time.RFC3339)
			item.FinishedAt = &t
		}
		resp.Items = append(resp.Items, item)
	}

	if firstPage {
		if err := countActivityHistory(ctx, f, allowedSet, &resp); err != nil {
			log.Printf("[WARN] GET /activity/history counts failed: %v", err)
		}
		if resp.Total != nil && len(memRows) > 0 {
			*resp.Total += len(memRows)
		}
	}
	_ = json.NewEncoder(w).Encode(resp)
}

// activityHistoryWhere builds the WHERE clause and its arguments. withTool is off when counting the
// tools themselves, so choosing one tool does not empty the list of the others.
func activityHistoryWhere(f activityHistoryFilter, allowedSet map[string]bool, withTool bool) (string, []any) {
	conds := []string{"TRUE"}
	args := []any{}
	add := func(cond string, vals ...any) {
		for _, v := range vals {
			args = append(args, v)
			cond = strings.Replace(cond, "?", "$"+strconv.Itoa(len(args)), 1)
		}
		conds = append(conds, cond)
	}
	if allowedSet != nil {
		ids := make([]string, 0, len(allowedSet))
		for id := range allowedSet {
			ids = append(ids, id)
		}
		add("h.scope_target_id = ANY(?::uuid[])", ids)
	}
	if f.targetID != "" {
		add("h.scope_target_id = ?::uuid", f.targetID)
	}
	if f.tool != "" && withTool {
		kind, tool, _ := strings.Cut(f.tool, ":")
		add("h.kind = ? AND h.tool = ?", kind, tool)
	}
	if f.state != "" {
		add("h.state = ?", f.state)
	}
	if f.via != "" {
		add("h.via = ?", f.via)
	}
	if !f.beforeAt.IsZero() {
		add(`(h.sort_at, h.run_id COLLATE "C") < (?::timestamptz, ?::text)`, f.beforeAt, f.beforeID)
	}
	return strings.Join(conds, " AND "), args
}

func queryActivityHistoryRefs(ctx context.Context, f activityHistoryFilter, allowedSet map[string]bool, limit int) ([]activityHistoryRef, error) {
	if dbPool == nil {
		return nil, nil
	}
	where, args := activityHistoryWhere(f, allowedSet, true)
	args = append(args, limit)
	rows, err := dbPool.Query(ctx, `SELECT h.kind, h.tool, h.run_id, COALESCE(h.scope_target_id::text, ''), h.state, h.via, h.sort_at
		FROM `+activityHistoryFromSQL()+`
		WHERE h.sort_at IS NOT NULL AND `+where+`
		ORDER BY h.sort_at DESC, h.run_id COLLATE "C" DESC LIMIT $`+strconv.Itoa(len(args)), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []activityHistoryRef
	for rows.Next() {
		var ref activityHistoryRef
		if err := rows.Scan(&ref.kind, &ref.tool, &ref.runID, &ref.targetID, &ref.state, &ref.via, &ref.at); err != nil {
			return nil, err
		}
		ref.at = ref.at.UTC()
		out = append(out, ref)
	}
	return out, rows.Err()
}

func loadActivityHistoryRows(ctx context.Context, refs []activityHistoryRef) (map[string]activityRawRow, error) {
	out := make(map[string]activityRawRow, len(refs))
	ids := make([]string, 0, len(refs))
	arms := []string{}
	seen := map[string]bool{}
	for _, ref := range refs {
		k, ok := ScanKindByKey(ref.kind)
		if !ok || k.MemoryOnly || k.Table == "" {
			continue
		}
		ids = append(ids, ref.runID)
		if !seen[ref.kind] {
			seen[ref.kind] = true
			arms = append(arms, activityArmForKind(k, activityArmIDs))
		}
	}
	if dbPool == nil || len(ids) == 0 {
		return out, nil
	}
	rows, err := dbPool.Query(ctx, wrapActivityOuterSQL(strings.Join(arms, "\nUNION ALL\n")), ids)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		row, serr := scanActivityRawRow(rows)
		if serr != nil {
			log.Printf("[WARN] GET /activity/history row skipped: %v", serr)
			continue
		}
		out[row.Kind+":"+row.RunID] = row
	}
	return out, rows.Err()
}

func countActivityHistory(ctx context.Context, f activityHistoryFilter, allowedSet map[string]bool, resp *ActivityHistoryResponse) error {
	total := 0
	resp.Tools = []ActivityHistoryTool{}
	if dbPool == nil {
		resp.Total = &total
		return nil
	}
	where, args := activityHistoryWhere(f, allowedSet, false)
	rows, err := dbPool.Query(ctx, `SELECT h.kind, h.tool, COUNT(*) FROM `+activityHistoryFromSQL()+` WHERE h.sort_at IS NOT NULL AND `+where+` GROUP BY 1, 2`, args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var kindKey, tool string
		var n sql.NullInt64
		if err := rows.Scan(&kindKey, &tool, &n); err != nil {
			return err
		}
		entry := ActivityHistoryTool{Key: kindKey, Label: kindKey, Count: int(n.Int64)}
		if k, ok := ScanKindByKey(kindKey); ok && k.Label != "" {
			entry.Label = k.Label
		}
		if tool != "" {
			entry.Key += ":" + tool
			entry.Label = tool
			if vt, ok := VectorToolByKey(tool); ok && vt.Name != "" {
				entry.Label = vt.Name
			}
		}
		if f.tool == "" || f.tool == entry.Key {
			total += entry.Count
		}
		resp.Tools = append(resp.Tools, entry)
	}
	sort.Slice(resp.Tools, func(i, j int) bool {
		return strings.ToLower(resp.Tools[i].Label) < strings.ToLower(resp.Tools[j].Label)
	})
	resp.Total = &total
	return rows.Err()
}
