package utils

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/gorilla/mux"
	"github.com/jackc/pgx/v5"
)

const (
	activityDefaultWindowSeconds = 600
	activityMinWindowSeconds     = 60
	activityMaxWindowSeconds     = 3600
	activityMaxLiveItems         = 200
	activityMaxFinishedItems     = 50
	activityStaleAfter           = 120 * time.Second
	activityCacheTTL             = time.Second
	activityRestartPrefix        = "Scan was interrupted by a server restart"

	activityLiveStatusListSQL = `'pending','queued','starting','awaiting_approval','running','processing','in_progress','scanning','active','cancelling','awaiting_input','paused'`
	activityActiveRunListSQL  = `'running','processing','in_progress','scanning','active'`
	activityPendingListSQL    = `'pending','queued','starting'`
	activityCancelledListSQL  = `'aborted','cancelled','canceled','stopped'`
	activityFailedListSQL     = `'error','failed','timeout'`
	activitySuccessListSQL    = `'success','completed','complete','done','finished'`
	activityWafLiveListSQL    = `'pending','queued','starting','running','processing','in_progress','scanning','active','cancelling'`
)

// ActivityResponse is the JSON payload returned by GET /activity (4.4.5).
type ActivityResponse struct {
	ServerTime    string         `json:"server_time"`
	WindowSeconds int            `json:"window_seconds"`
	PollAfterMs   int            `json:"poll_after_ms"`
	RunningCount  int            `json:"running_count"`
	NeedsOKCount  int            `json:"needs_ok_count"`
	Items         []ActivityItem `json:"items"`
	// Assistant is set while an AI assistant has used the framework in the last minute.
	Assistant *AssistantPresence `json:"assistant"`
}

// ActivityItem describes one running or recently finished scan run (4.4.5).
type ActivityItem struct {
	Key                string                 `json:"key"`
	Kind               string                 `json:"kind"`
	Tool               string                 `json:"tool"`
	Label              string                 `json:"label"`
	Workflow           string                 `json:"workflow"`
	Section            string                 `json:"section"`
	RunID              string                 `json:"run_id"`
	ScopeTarget        *ActivityScopeTarget   `json:"scope_target"`
	Parent             *ActivityParent        `json:"parent"`
	StartedBy          *ActivityStartedBy     `json:"started_by"`
	State              string                 `json:"state"`
	WaitingFor         *string                `json:"waiting_for"`
	RawStatus          string                 `json:"raw_status"`
	RunnerAlive        bool                   `json:"runner_alive"`
	Stale              bool                   `json:"stale"`
	StartedAt          string                 `json:"started_at"`
	ExpiresAt          *string                `json:"expires_at,omitempty"`
	FinishedAt         *string                `json:"finished_at"`
	Progress           *ActivityProgress      `json:"progress"`
	Error              *string                `json:"error"`
	UnrecognizedStatus *string                `json:"unrecognized_status"`
	Result             *ActivityResult        `json:"result"`
	Stop               *ActivityStop          `json:"stop"`
	Cancel             ActivityCancel         `json:"cancel"`
	Approve            *ActivityApprove       `json:"approve"`
	Meta               map[string]interface{} `json:"meta"`

	// Internal fields used for sorting and counting (not serialized).
	startedAtTime  time.Time
	finishedAtTime *time.Time
}

type ActivityScopeTarget struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	Type       string `json:"type"`
	Restricted bool   `json:"restricted"`
}

type ActivityParent struct {
	Kind  string `json:"kind"`
	RunID string `json:"run_id"`
}

type ActivityStartedBy struct {
	Via    string  `json:"via"`
	UserID *string `json:"user_id"`
	Name   *string `json:"name"`
	You    bool    `json:"you"`
}

type ActivityProgress struct {
	Done  *int    `json:"done"`
	Total *int    `json:"total"`
	Unit  *string `json:"unit"`
	Label *string `json:"label"`
	Item  *string `json:"item"`
}

type ActivityResult struct {
	Count int    `json:"count"`
	Noun  string `json:"noun"`
}

type ActivityStop struct {
	By      *string `json:"by"`
	You     bool    `json:"you"`
	Name    *string `json:"name"`
	Reason  *string `json:"reason"`
	Detail  *string `json:"detail"`
	Results string  `json:"results"`
}

type ActivityCancel struct {
	Allowed bool   `json:"allowed"`
	Reason  string `json:"reason,omitempty"`
	Method  string `json:"method,omitempty"`
	URL     string `json:"url,omitempty"`
	Stops   string `json:"stops"`
	Results string `json:"results"`
}

type ActivityApprove struct {
	Allowed    bool   `json:"allowed"`
	Reason     string `json:"reason,omitempty"`
	ApproveURL string `json:"approve_url,omitempty"`
	DeclineURL string `json:"decline_url,omitempty"`
}

// LatestTargetRun is one entry of latest_runs on GET /scope-target-metrics (1.12.8).
type LatestTargetRun struct {
	Kind       string  `json:"kind"`
	Status     string  `json:"status"`
	StartedAt  string  `json:"started_at"`
	FinishedAt *string `json:"finished_at"`
}

// activityRawRow is scanned from the UNION ALL query or adapted from in-memory detected flow runs.
type activityRawRow struct {
	Kind              string
	RunID             string
	ScopeTargetID     string
	TargetName        string
	TargetType        string
	TargetVisibility  string
	RawStatus         string
	StartedAt         time.Time
	FinishedAt        *time.Time
	CancelRequested   bool
	ProgressDone      sql.NullInt64
	ProgressTotal     sql.NullInt64
	ProgressLabel     string
	ProgressItem      string
	Error             string
	AutoScanSessionID string
	ResultCount       sql.NullInt64
	Meta              map[string]interface{}
	Placement         string
	StartedVia        string
	StartedByUserID   string
	StartedByName     string
	StoppedBy         string
	StoppedByUserID   string
	StoppedByName     string
	StopReason        string
	StopDetail        string
	MemoryRunnerAlive *bool
}

type activityStateInput struct {
	Kind            string
	Label           string
	RawStatus       string
	CancelRequested bool
	RunnerAlive     bool
	Error           string
	Meta            map[string]interface{}
	StopReason      string
}

type activityStateResult struct {
	State                string
	WaitingFor           string
	UnrecognizedStatus   string
	ErrorOverride        string
	SafetyLimitFallback  bool
	ForceStopResults     string
	OmitFromActivityList bool
}

// activityState maps any raw status string from any scan table into the closed 9-state vocabulary
// of 4.4.4. No tenth word is ever returned.
func activityState(in activityStateInput) activityStateResult {
	raw := strings.ToLower(strings.TrimSpace(in.RawStatus))
	switch raw {
	case "pending", "queued", "planned", "starting":
		return activityStateResult{State: "queued"}
	case "awaiting_approval":
		if in.Kind == "scan_approval" {
			return activityStateResult{State: "queued", WaitingFor: "your_ok"}
		}
	case "running", "processing", "in_progress", "scanning", "active":
		if in.CancelRequested {
			return activityStateResult{State: "cancelling"}
		}
		return activityStateResult{State: "running"}
	case "cancelling":
		return activityStateResult{State: "cancelling"}
	case "awaiting_input":
		return activityStateResult{State: "paused", WaitingFor: "your_input"}
	case "paused":
		return activityStateResult{State: "paused"}
	case "cancelled", "canceled", "stopped", "aborted":
		if in.RunnerAlive {
			return activityStateResult{State: "cancelling"}
		}
		res := activityStateResult{State: "cancelled"}
		if raw == "aborted" {
			if in.Kind == "flow_detection" || in.Kind == "endpoint_validation" {
				res.SafetyLimitFallback = true
			} else if in.Kind == "endpoint_scan" {
				note := ""
				if in.Meta != nil {
					if s, ok := in.Meta["note"].(string); ok {
						note = s
					}
				}
				if !strings.Contains(strings.ToLower(note), "cancelled by the operator") {
					res.SafetyLimitFallback = true
				}
			} else if in.StopReason == "safety_limit" {
				res.SafetyLimitFallback = true
			}
		}
		return res
	case "success", "completed", "complete", "done", "finished":
		if in.Kind == "vector_scan" && in.CancelRequested {
			return activityStateResult{State: "cancelled", ForceStopResults: "kept"}
		}
		if in.StopReason == "run_time_limit" {
			return activityStateResult{
				State:         "partial",
				ErrorOverride: "Stopped at the run limit. Results found up to then are kept.",
			}
		}
		return activityStateResult{State: "completed"}
	case "approved":
		if in.Kind == "scan_approval" {
			return activityStateResult{State: "completed", OmitFromActivityList: true}
		}
	case "partial", TriageRunIncomplete:
		return activityStateResult{State: "partial"}
	case "error", "failed", "timeout":
		if strings.HasPrefix(strings.TrimSpace(in.Error), activityRestartPrefix) {
			return activityStateResult{State: "interrupted"}
		}
		return activityStateResult{State: "failed"}
	case "interrupted":
		return activityStateResult{State: "interrupted"}
	}

	label := in.Label
	if label == "" {
		label = in.Kind
	}
	return activityStateResult{
		State:              "failed",
		UnrecognizedStatus: in.RawStatus,
		ErrorOverride:      fmt.Sprintf("Unrecognized status %q from %s.", in.RawStatus, label),
	}
}

func isActivityLiveState(state string) bool {
	switch state {
	case "queued", "running", "paused", "cancelling":
		return true
	default:
		return false
	}
}

// activityArmMode says which runs one arm of the activity UNION returns.
type activityArmMode int

const (
	activityArmWindow activityArmMode = iota // live runs, plus those finished within $1 seconds when $2
	activityArmSingle                        // the run with id $1
	activityArmIDs                           // the runs whose id is in $1
)

func activityArmForKind(k ScanKind, mode activityArmMode) string {
	if k.Key == "waf_probe_run" {
		where := "WHERE t.run_id IS NOT NULL"
		having := fmt.Sprintf(
			"HAVING BOOL_OR(t.status IN (%s)) OR ($2 AND MAX(t.finished_at) >= NOW() - make_interval(secs => $1))",
			activityLiveStatusListSQL,
		)
		switch mode {
		case activityArmSingle:
			where, having = "WHERE t.run_id = $1::uuid", ""
		case activityArmIDs:
			where, having = "WHERE t.run_id = ANY($1::uuid[])", ""
		}
		return fmt.Sprintf(`SELECT
			'waf_probe_run'::text AS kind,
			t.run_id::text AS run_id,
			(array_agg(t.scope_target_id))[1] AS scope_target_id,
			CASE
				WHEN BOOL_OR(t.status IN (%s)) THEN 'running'
				WHEN BOOL_OR(t.status = 'cancelling') THEN 'cancelling'
				WHEN BOOL_OR(t.status IN (%s)) THEN 'pending'
				WHEN BOOL_OR(t.status IN (%s)) THEN 'aborted'
				WHEN BOOL_OR(t.status IN (%s)) AND BOOL_OR(t.status IN (%s)) THEN 'partial'
				WHEN BOOL_OR(t.status IN (%s)) THEN 'error'
				ELSE 'success'
			END::text AS raw_status,
			(MIN(t.created_at))::timestamptz AS started_at,
			CASE
				WHEN BOOL_OR(t.status IN (%s)) THEN NULL::timestamptz
				ELSE MAX(t.finished_at)
			END AS finished_at,
			FALSE AS cancel_requested,
			COUNT(*) FILTER (WHERE t.status NOT IN (%s))::int AS progress_done,
			COUNT(*)::int AS progress_total,
			''::text AS progress_label,
			COALESCE(MAX(CASE WHEN t.status IN (%s) THEN t.url END), '')::text AS progress_item,
			LEFT(COALESCE(MAX(NULLIF(t.error, '')), ''), 300)::text AS error,
			NULL::uuid AS auto_scan_session_id,
			NULL::int AS result_count,
			'{}'::jsonb AS meta
		FROM waf_probe_scans t
		%s
		GROUP BY t.run_id
		%s`,
			activityActiveRunListSQL,
			activityPendingListSQL,
			activityCancelledListSQL,
			activityFailedListSQL, activitySuccessListSQL,
			activityFailedListSQL,
			activityLiveStatusListSQL,
			activityWafLiveListSQL,
			activityActiveRunListSQL,
			where,
			having,
		)
	}

	progDone := "t.progress_done"
	if k.Progress.Done != "" {
		progDone = fmt.Sprintf("(%s)::int", k.Progress.Done)
	}
	progTotal := "t.progress_total"
	if k.Progress.Total != "" {
		progTotal = fmt.Sprintf("(%s)::int", k.Progress.Total)
	}
	progLabel := "COALESCE(t.progress_label, '')"
	if k.Progress.Label != "" {
		progLabel = fmt.Sprintf("COALESCE((%s)::text, '')", k.Progress.Label)
	}
	progItem := "COALESCE(t.progress_item, '')"
	if k.Progress.Item != "" {
		progItem = fmt.Sprintf("COALESCE((%s)::text, '')", k.Progress.Item)
	}
	autoScanCol := "NULL::uuid"
	if k.AutoScanColumn != "" {
		autoScanCol = "t." + k.AutoScanColumn
	}
	resCount := "NULL::int"
	if k.ResultCountExpr != "" {
		resCount = fmt.Sprintf("(%s)::int", k.ResultCountExpr)
	}
	metaExpr := "'{}'::jsonb"
	switch k.Key {
	case "vector_scan":
		metaExpr = "jsonb_build_object('category', COALESCE(t.category, ''), 'tool', COALESCE(t.tool, ''))"
	case "auto_scan":
		metaExpr = "jsonb_build_object('current_step', COALESCE((SELECT st.current_step FROM auto_scan_state st WHERE st.scope_target_id = t.scope_target_id ORDER BY st.updated_at DESC LIMIT 1), ''))"
	case "endpoint_scan":
		metaExpr = "jsonb_build_object('note', COALESCE(t.note, ''))"
	case "custom_tool":
		metaExpr = "jsonb_build_object('step_key', COALESCE(t.step_key, ''), 'tool_slug', COALESCE(t.tool_slug, ''), 'tool_name', COALESCE(t.tool_name, ''))"
	}

	var where string
	switch mode {
	case activityArmSingle:
		where = fmt.Sprintf("WHERE t.%s = $1::uuid", k.idCol())
	case activityArmIDs:
		where = fmt.Sprintf("WHERE t.%s = ANY($1::uuid[])", k.idCol())
	default:
		cond := fmt.Sprintf(
			"(t.%s IN (%s) OR ($2 AND t.finished_at >= NOW() - make_interval(secs => $1)))",
			k.statusCol(), activityLiveStatusListSQL,
		)
		if k.Key == "waf_probe" {
			where = "WHERE t.run_id IS NULL AND " + cond
		} else {
			where = "WHERE " + cond
		}
	}

	return fmt.Sprintf(`SELECT
		'%s'::text AS kind,
		t.%s::text AS run_id,
		t.%s AS scope_target_id,
		COALESCE(%s, '') AS raw_status,
		(t.%s)::timestamptz AS started_at,
		t.finished_at,
		(%s)::boolean AS cancel_requested,
		%s AS progress_done,
		%s AS progress_total,
		%s::text AS progress_label,
		%s::text AS progress_item,
		LEFT(COALESCE(%s, ''), 300)::text AS error,
		%s AS auto_scan_session_id,
		%s AS result_count,
		%s AS meta
	FROM %s t
	%s`,
		k.Key,
		k.idCol(),
		k.targetCol(),
		k.rawStatusSQL(),
		k.startedAtCol(),
		k.cancelRequestedSQL(),
		progDone,
		progTotal,
		progLabel,
		progItem,
		k.errorSQL(),
		autoScanCol,
		resCount,
		metaExpr,
		k.Table,
		where,
	)
}

func wrapActivityOuterSQL(innerSQL string) string {
	return `SELECT
	u.kind,
	u.run_id,
	COALESCE(u.scope_target_id::text, '') AS scope_target_id,
	COALESCE(st.scope_target, '') AS target_name,
	COALESCE(st.type, '') AS target_type,
	COALESCE(st.visibility, 'workspace') AS target_visibility,
	u.raw_status,
	u.started_at,
	u.finished_at,
	u.cancel_requested,
	u.progress_done,
	u.progress_total,
	u.progress_label,
	u.progress_item,
	u.error,
	COALESCE(u.auto_scan_session_id::text, '') AS auto_scan_session_id,
	u.result_count,
	u.meta,
	COALESCE(m.placement, '') AS placement,
	COALESCE(NULLIF(NULLIF(m.started_via, ''), 'auto_scan'), pm.started_via, m.started_via, '') AS started_via,
	COALESCE(m.started_by_user_id::text, pm.started_by_user_id::text, '') AS started_by_user_id,
	COALESCE(su.display_name, '') AS started_by_name,
	COALESCE(m.stopped_by, '') AS stopped_by,
	COALESCE(m.stopped_by_user_id::text, '') AS stopped_by_user_id,
	COALESCE(xu.display_name, '') AS stopped_by_name,
	COALESCE(m.stop_reason, '') AS stop_reason,
	COALESCE(m.stop_detail, '') AS stop_detail
FROM (
` + innerSQL + `
) u
LEFT JOIN scope_targets st ON st.id = u.scope_target_id
LEFT JOIN scan_run_meta m ON m.kind = u.kind AND m.run_id = u.run_id
LEFT JOIN scan_run_meta pm ON pm.kind = 'auto_scan' AND u.auto_scan_session_id IS NOT NULL AND pm.run_id = u.auto_scan_session_id::text
LEFT JOIN users su ON su.id = COALESCE(m.started_by_user_id, pm.started_by_user_id)
LEFT JOIN users xu ON xu.id = m.stopped_by_user_id`
}

func buildActivityQuerySQL() (string, int) {
	arms := make([]string, 0, len(scanKindOrdered))
	for _, k := range scanKindOrdered {
		if k.MemoryOnly || k.Table == "" || k.Key == "ffuf" {
			continue
		}
		arms = append(arms, activityArmForKind(k, activityArmWindow))
	}
	return wrapActivityOuterSQL(strings.Join(arms, "\nUNION ALL\n")), len(arms)
}

func buildSingleKindStateSQL(k ScanKind) string {
	return wrapActivityOuterSQL(activityArmForKind(k, activityArmSingle)) + "\nLIMIT 1"
}

func buildAutoScanLiveChildSQL() string {
	arms := make([]string, 0, 24)
	for _, k := range scanKindOrdered {
		if k.MemoryOnly || k.Aggregate || k.Table == "" || k.AutoScanColumn == "" || k.Key == "ffuf" {
			continue
		}
		arms = append(arms, fmt.Sprintf(
			`SELECT 1 FROM %s WHERE %s = $1::uuid AND %s IN (%s)`,
			k.Table, k.AutoScanColumn, k.statusCol(), activityLiveStatusListSQL,
		))
	}
	if len(arms) == 0 {
		return "SELECT FALSE"
	}
	return "SELECT EXISTS (" + strings.Join(arms, " UNION ALL ") + ")"
}

func buildLatestRunsSQL() (string, int) {
	arms := make([]string, 0, len(scanKindOrdered))
	for _, k := range scanKindOrdered {
		if k.MemoryOnly || k.Aggregate || k.Table == "" || k.Key == "ffuf" {
			continue
		}
		arms = append(arms, fmt.Sprintf(
			`SELECT '%s'::text AS kind, t.%s AS scope_target_id, COALESCE(%s, '') AS raw_status, (t.%s)::timestamptz AS started_at, t.finished_at FROM %s t WHERE t.%s IS NOT NULL`,
			k.Key, k.targetCol(), k.rawStatusSQL(), k.startedAtCol(), k.Table, k.targetCol(),
		))
	}
	q := `SELECT DISTINCT ON (scope_target_id)
	scope_target_id::text,
	kind,
	raw_status,
	started_at,
	finished_at
FROM (
` + strings.Join(arms, "\nUNION ALL\n") + `
) u
ORDER BY scope_target_id, started_at DESC`
	return q, len(arms)
}

var (
	activitySQLOnce       sync.Once
	activityFullQuerySQL  string
	activityArmCount      int
	autoScanLiveChildSQL  string
	latestRunsQuerySQL    string
	latestRunsArmCount    int
	activityCacheMu       sync.Mutex
	activityResponseCache = map[string]activityCacheEntry{}
)

type activityCacheEntry struct {
	expiresAt time.Time
	payload   []byte
}

func initActivitySQL() {
	activitySQLOnce.Do(func() {
		activityFullQuerySQL, activityArmCount = buildActivityQuerySQL()
		autoScanLiveChildSQL = buildAutoScanLiveChildSQL()
		latestRunsQuerySQL, latestRunsArmCount = buildLatestRunsSQL()
	})
}

// InvalidateActivityCache clears the short-lived GET /activity response cache.
func InvalidateActivityCache() {
	activityCacheMu.Lock()
	clear(activityResponseCache)
	activityCacheMu.Unlock()
}

func scanActivityRawRow(scanner interface{ Scan(dest ...any) error }) (activityRawRow, error) {
	var row activityRawRow
	var finishedAt sql.NullTime
	var metaRaw []byte
	err := scanner.Scan(
		&row.Kind,
		&row.RunID,
		&row.ScopeTargetID,
		&row.TargetName,
		&row.TargetType,
		&row.TargetVisibility,
		&row.RawStatus,
		&row.StartedAt,
		&finishedAt,
		&row.CancelRequested,
		&row.ProgressDone,
		&row.ProgressTotal,
		&row.ProgressLabel,
		&row.ProgressItem,
		&row.Error,
		&row.AutoScanSessionID,
		&row.ResultCount,
		&metaRaw,
		&row.Placement,
		&row.StartedVia,
		&row.StartedByUserID,
		&row.StartedByName,
		&row.StoppedBy,
		&row.StoppedByUserID,
		&row.StoppedByName,
		&row.StopReason,
		&row.StopDetail,
	)
	if err != nil {
		return row, err
	}
	if finishedAt.Valid {
		t := finishedAt.Time.UTC()
		row.FinishedAt = &t
	}
	row.StartedAt = row.StartedAt.UTC()
	row.Meta = map[string]interface{}{}
	if len(metaRaw) > 0 {
		_ = json.Unmarshal(metaRaw, &row.Meta)
	}
	return row, nil
}

func strPtrIfNonEmpty(s string) *string {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil
	}
	return &s
}

func buildActivityItem(
	ctx context.Context,
	now time.Time,
	user *AuthUser,
	kind ScanKind,
	row activityRawRow,
	autoScanHasLiveChild bool,
	canWriteFn func(targetID string) bool,
) (ActivityItem, bool) {
	meta := row.Meta
	if meta == nil {
		meta = map[string]interface{}{}
	}
	toolID := kind.Tool
	label := kind.Label
	if kind.Key == "vector_scan" {
		if vtKey, ok := meta["tool"].(string); ok && strings.TrimSpace(vtKey) != "" {
			toolID = strings.TrimSpace(vtKey)
			if vt, found := VectorToolByKey(toolID); found && vt.Name != "" {
				label = vt.Name
			} else {
				label = toolID
			}
		}
	} else if kind.Key == "custom_tool" {
		if slug, ok := meta["tool_slug"].(string); ok && strings.TrimSpace(slug) != "" {
			toolID = "own-" + strings.TrimSpace(slug)
		}
		if name, ok := meta["tool_name"].(string); ok && strings.TrimSpace(name) != "" {
			label = strings.TrimSpace(name)
		}
	}

	section := strings.TrimSpace(row.Placement)
	if section == "" && kind.SectionFor != nil {
		section = kind.SectionFor(ActivityRow{
			Kind:            kind.Key,
			ScopeTargetType: row.TargetType,
			Meta:            meta,
		})
	}
	if section == "" {
		section = kind.Section
	}

	var runnerAlive bool
	switch {
	case row.MemoryRunnerAlive != nil:
		runnerAlive = *row.MemoryRunnerAlive
	case kind.Key == "auto_scan":
		runnerAlive = IsAutoScanOrchestratorAlive(row.RunID) || autoScanHasLiveChild
	case kind.Cancel == CancelFlip:
		runnerAlive = ScanRunAlive(row.RunID)
	case kind.Key == "metadata" || kind.Key == "waf_probe":
		runnerAlive = ScanRunAlive(row.RunID)
	default:
		runnerAlive = false
	}

	st := activityState(activityStateInput{
		Kind:            kind.Key,
		Label:           label,
		RawStatus:       row.RawStatus,
		CancelRequested: row.CancelRequested,
		RunnerAlive:     runnerAlive,
		Error:           row.Error,
		Meta:            meta,
		StopReason:      row.StopReason,
	})

	item := ActivityItem{
		Key:            kind.Key + ":" + row.RunID,
		Kind:           kind.Key,
		Tool:           toolID,
		Label:          label,
		Workflow:       kind.Workflow,
		Section:        section,
		RunID:          row.RunID,
		State:          st.State,
		RawStatus:      row.RawStatus,
		RunnerAlive:    runnerAlive,
		StartedAt:      row.StartedAt.UTC().Format(time.RFC3339),
		Meta:           meta,
		startedAtTime:  row.StartedAt.UTC(),
		finishedAtTime: row.FinishedAt,
	}
	if row.FinishedAt != nil {
		f := row.FinishedAt.UTC().Format(time.RFC3339)
		item.FinishedAt = &f
	}
	if st.WaitingFor != "" {
		wf := st.WaitingFor
		item.WaitingFor = &wf
	}
	if st.UnrecognizedStatus != "" {
		us := st.UnrecognizedStatus
		item.UnrecognizedStatus = &us
	}
	if st.ErrorOverride != "" {
		eo := st.ErrorOverride
		item.Error = &eo
	} else if strings.TrimSpace(row.Error) != "" && (st.State == "failed" || st.State == "interrupted" || st.State == "partial") {
		e := strings.TrimSpace(row.Error)
		item.Error = &e
	}

	if row.ScopeTargetID != "" {
		item.ScopeTarget = &ActivityScopeTarget{
			ID:         row.ScopeTargetID,
			Name:       row.TargetName,
			Type:       row.TargetType,
			Restricted: strings.EqualFold(row.TargetVisibility, "restricted"),
		}
	}
	if row.AutoScanSessionID != "" {
		item.Parent = &ActivityParent{
			Kind:  "auto_scan",
			RunID: row.AutoScanSessionID,
		}
	}
	if row.StartedVia != "" || row.StartedByUserID != "" {
		via := row.StartedVia
		if via == "" {
			via = "browser"
		}
		item.StartedBy = &ActivityStartedBy{
			Via:    via,
			UserID: strPtrIfNonEmpty(row.StartedByUserID),
			Name:   strPtrIfNonEmpty(row.StartedByName),
			You:    user != nil && row.StartedByUserID != "" && user.ID == row.StartedByUserID,
		}
	}

	if row.ProgressDone.Valid || (row.ProgressTotal.Valid && row.ProgressTotal.Int64 > 0) || strings.TrimSpace(row.ProgressLabel) != "" || strings.TrimSpace(row.ProgressItem) != "" {
		p := &ActivityProgress{
			Unit:  strPtrIfNonEmpty(kind.ProgressUnit),
			Label: strPtrIfNonEmpty(row.ProgressLabel),
			Item:  strPtrIfNonEmpty(row.ProgressItem),
		}
		if row.ProgressDone.Valid {
			d := int(row.ProgressDone.Int64)
			p.Done = &d
		}
		if row.ProgressTotal.Valid && row.ProgressTotal.Int64 > 0 {
			tot := int(row.ProgressTotal.Int64)
			p.Total = &tot
		}
		item.Progress = p
	}

	// Result count: only on finished states (completed, partial, cancelled, interrupted)
	// for kinds that declare ResultCountExpr, and never for a cancelled discard kind.
	if kind.ResultCountExpr != "" && kind.ResultNoun != "" && row.ResultCount.Valid {
		switch st.State {
		case "completed", "partial", "interrupted":
			item.Result = &ActivityResult{Count: int(row.ResultCount.Int64), Noun: kind.ResultNoun}
		case "cancelled":
			if kind.OnCancel != "discard" {
				item.Result = &ActivityResult{Count: int(row.ResultCount.Int64), Noun: kind.ResultNoun}
			}
		}
	}

	// Stop metadata: present for cancelling, cancelled, and interrupted items; null otherwise.
	if st.State == "cancelling" || st.State == "cancelled" || st.State == "interrupted" {
		resultsWord := kind.CancelResultsWord()
		if st.ForceStopResults != "" {
			resultsWord = st.ForceStopResults
		}
		by := strings.TrimSpace(row.StoppedBy)
		reason := strings.TrimSpace(row.StopReason)
		detail := strings.TrimSpace(row.StopDetail)
		if st.SafetyLimitFallback && by == "" && reason == "" {
			by = "limit"
			reason = "safety_limit"
		}
		if reason == "declined" || reason == "approval_timeout" {
			resultsWord = "none"
		}
		item.Stop = &ActivityStop{
			By:      strPtrIfNonEmpty(by),
			You:     user != nil && row.StoppedByUserID != "" && user.ID == row.StoppedByUserID,
			Name:    strPtrIfNonEmpty(row.StoppedByName),
			Reason:  strPtrIfNonEmpty(reason),
			Detail:  strPtrIfNonEmpty(detail),
			Results: resultsWord,
		}
	}

	// Stale: live state (not waiting for approval), no live runner in this process, started > 120s ago.
	if isActivityLiveState(st.State) && st.WaitingFor == "" && !runnerAlive && now.Sub(row.StartedAt) > activityStaleAfter {
		item.Stale = true
	}

	// Cancel declaration.
	cancel := ActivityCancel{
		Stops:   kind.Stops.String(),
		Results: kind.CancelResultsWord(),
	}
	switch {
	case st.WaitingFor == "your_ok":
		cancel.Allowed = false
		cancel.Reason = "waiting_for_your_ok"
	case kind.Cancel == CancelNone:
		cancel.Allowed = false
		cancel.Reason = "not_cancellable"
	case !isActivityLiveState(st.State):
		cancel.Allowed = false
		cancel.Reason = "finished"
	case !canWriteFn(row.ScopeTargetID):
		cancel.Allowed = false
		cancel.Reason = "read_only_access"
	default:
		cancel.Allowed = true
		cancel.Method = http.MethodPost
		cancel.URL = fmt.Sprintf("/api/scans/%s/%s/cancel", kind.Key, row.RunID)
	}
	item.Cancel = cancel

	// Remove internal-only endpoint_scan note from serialized meta if empty, or leave harmless meta.
	if kind.Key == "endpoint_scan" {
		delete(item.Meta, "note")
	}
	return item, st.OmitFromActivityList
}

func enrichMemoryActivityRows(ctx context.Context, rows []detectedFlowActivityRow) []activityRawRow {
	if len(rows) == 0 {
		return nil
	}
	targetMeta := map[string]struct{ name, typ, vis string }{}
	userNames := map[string]string{}

	if dbPool != nil {
		targetIDs := make([]string, 0, len(rows))
		seenTarget := map[string]bool{}
		userIDs := make([]string, 0, len(rows)*2)
		seenUser := map[string]bool{}
		for _, r := range rows {
			if r.ScopeTargetID != "" && !seenTarget[r.ScopeTargetID] {
				seenTarget[r.ScopeTargetID] = true
				targetIDs = append(targetIDs, r.ScopeTargetID)
			}
			for _, uid := range []string{r.StartedByUserID, r.StoppedByUserID} {
				if uid != "" && !seenUser[uid] {
					seenUser[uid] = true
					userIDs = append(userIDs, uid)
				}
			}
		}
		if len(targetIDs) > 0 {
			if qRows, err := dbPool.Query(ctx,
				`SELECT id::text, scope_target, type, COALESCE(visibility, 'workspace') FROM scope_targets WHERE id::text = ANY($1)`,
				targetIDs); err == nil {
				for qRows.Next() {
					var id, name, typ, vis string
					if qRows.Scan(&id, &name, &typ, &vis) == nil {
						targetMeta[id] = struct{ name, typ, vis string }{name, typ, vis}
					}
				}
				qRows.Close()
			}
		}
		if len(userIDs) > 0 {
			if uRows, err := dbPool.Query(ctx,
				`SELECT id::text, COALESCE(display_name, '') FROM users WHERE id::text = ANY($1)`,
				userIDs); err == nil {
				for uRows.Next() {
					var id, name string
					if uRows.Scan(&id, &name) == nil {
						userNames[id] = name
					}
				}
				uRows.Close()
			}
		}
	}

	out := make([]activityRawRow, 0, len(rows))
	for _, r := range rows {
		tm := targetMeta[r.ScopeTargetID]
		alive := r.RunnerAlive
		ar := activityRawRow{
			Kind:              "detected_flow_run",
			RunID:             r.RunID,
			ScopeTargetID:     r.ScopeTargetID,
			TargetName:        tm.name,
			TargetType:        tm.typ,
			TargetVisibility:  tm.vis,
			RawStatus:         r.Status,
			StartedAt:         r.StartedAt.UTC(),
			FinishedAt:        r.FinishedAt,
			ProgressDone:      sql.NullInt64{Int64: int64(r.ProgressDone), Valid: true},
			ProgressTotal:     sql.NullInt64{Int64: int64(r.ProgressTotal), Valid: r.ProgressTotal > 0},
			Error:             r.Error,
			Meta:              map[string]interface{}{},
			Placement:         r.Placement,
			StartedVia:        r.StartedVia,
			StartedByUserID:   r.StartedByUserID,
			StartedByName:     userNames[r.StartedByUserID],
			StoppedBy:         r.StoppedBy,
			StoppedByUserID:   r.StoppedByUserID,
			StoppedByName:     userNames[r.StoppedByUserID],
			StopReason:        r.StopReason,
			StopDetail:        r.StopDetail,
			MemoryRunnerAlive: &alive,
		}
		out = append(out, ar)
	}
	return out
}

// GetActivity answers GET /activity (4.4.2-4.4.5).
func GetActivity(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	initActivitySQL()

	ctx := r.Context()
	user := AuthUserFromContext(ctx)
	if user == nil {
		WriteError(w, http.StatusUnauthorized, "unauthenticated", "Authentication required")
		return
	}

	q := r.URL.Query()
	targetFilter := strings.TrimSpace(q.Get("scope_target_id"))
	if targetFilter != "" {
		if _, err := uuid.Parse(targetFilter); err != nil {
			WriteError(w, http.StatusBadRequest, "invalid_scope_target_id", "scope_target_id must be a valid UUID")
			return
		}
	}

	windowSeconds := activityDefaultWindowSeconds
	if ws := strings.TrimSpace(q.Get("window_seconds")); ws != "" {
		if n, err := strconv.Atoi(ws); err == nil {
			windowSeconds = n
		}
	}
	if windowSeconds < activityMinWindowSeconds {
		windowSeconds = activityMinWindowSeconds
	}
	if windowSeconds > activityMaxWindowSeconds {
		windowSeconds = activityMaxWindowSeconds
	}

	includeFinished := true
	if inc := strings.TrimSpace(q.Get("include_finished")); inc != "" {
		if b, err := strconv.ParseBool(inc); err == nil {
			includeFinished = b
		}
	}

	cacheKey := fmt.Sprintf("%s|%t|%s|%d|%t", user.ID, user.IsAdmin(), targetFilter, windowSeconds, includeFinished)
	now := time.Now().UTC()
	activityCacheMu.Lock()
	if entry, ok := activityResponseCache[cacheKey]; ok && now.Before(entry.expiresAt) {
		payload := entry.payload
		activityCacheMu.Unlock()
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(payload)
		return
	}
	activityCacheMu.Unlock()

	allowedSet, err := AccessibleScopeTargetIDSet(ctx, user)
	if err != nil {
		log.Printf("[WARN] GET /activity ACL lookup failed: %v", err)
		WriteError(w, http.StatusInternalServerError, "db_error", "Failed checking target access")
		return
	}

	rawRows := make([]activityRawRow, 0, 32)
	if dbPool != nil {
		rows, err := dbPool.Query(ctx, activityFullQuerySQL, windowSeconds, includeFinished)
		if err != nil {
			log.Printf("[ERROR] GET /activity query failed: %v", err)
			WriteError(w, http.StatusInternalServerError, "db_error", "Failed loading activity")
			return
		}
		for rows.Next() {
			row, serr := scanActivityRawRow(rows)
			if serr != nil {
				log.Printf("[WARN] GET /activity scan row error: %v", serr)
				continue
			}
			rawRows = append(rawRows, row)
		}
		rows.Close()
	}

	// Append in-memory detected flow runs.
	memRows := detectedFlowRuns.activityItems(time.Duration(windowSeconds)*time.Second, targetFilter)
	rawRows = append(rawRows, enrichMemoryActivityRows(ctx, memRows)...)

	// Filter by target filter and ACL, and note which auto_scan sessions have a live child.
	filtered := make([]activityRawRow, 0, len(rawRows))
	liveAutoScanChildren := map[string]bool{}
	for _, row := range rawRows {
		if targetFilter != "" && row.ScopeTargetID != targetFilter {
			continue
		}
		if row.ScopeTargetID == "" {
			if !user.IsAdmin() {
				continue
			}
		} else if allowedSet != nil && !allowedSet[row.ScopeTargetID] {
			continue
		}
		filtered = append(filtered, row)

		if row.AutoScanSessionID != "" {
			if k, ok := ScanKindByKey(row.Kind); ok {
				alive := k.Cancel == CancelFlip && ScanRunAlive(row.RunID)
				st := activityState(activityStateInput{
					Kind:            k.Key,
					Label:           k.Label,
					RawStatus:       row.RawStatus,
					CancelRequested: row.CancelRequested,
					RunnerAlive:     alive,
					Error:           row.Error,
					Meta:            row.Meta,
					StopReason:      row.StopReason,
				})
				if isActivityLiveState(st.State) {
					liveAutoScanChildren[row.AutoScanSessionID] = true
				}
			}
		}
	}

	// Memoized per-target write check.
	writeCache := map[string]bool{}
	canWriteTarget := func(targetID string) bool {
		if targetID == "" {
			return user.IsAdmin()
		}
		if v, ok := writeCache[targetID]; ok {
			return v
		}
		allowed, _, _, cerr := CanAccessScopeTarget(ctx, user, targetID, true)
		if cerr != nil {
			allowed = false
		}
		writeCache[targetID] = allowed
		return allowed
	}

	waiting := make([]ActivityItem, 0)
	live := make([]ActivityItem, 0)
	finished := make([]ActivityItem, 0)

	for _, row := range filtered {
		kind, ok := ScanKindByKey(row.Kind)
		if !ok {
			continue
		}
		item, omit := buildActivityItem(ctx, now, user, kind, row, liveAutoScanChildren[row.RunID], canWriteTarget)
		if omit {
			continue
		}
		if item.WaitingFor != nil && *item.WaitingFor == "your_ok" {
			waiting = append(waiting, item)
		} else if isActivityLiveState(item.State) {
			live = append(live, item)
		} else if includeFinished {
			finished = append(finished, item)
		}
	}

	sort.SliceStable(waiting, func(i, j int) bool {
		return waiting[i].startedAtTime.Before(waiting[j].startedAtTime)
	})
	sort.SliceStable(live, func(i, j int) bool {
		return live[i].startedAtTime.Before(live[j].startedAtTime)
	})
	sort.SliceStable(finished, func(i, j int) bool {
		ti := finished[i].startedAtTime
		if finished[i].finishedAtTime != nil {
			ti = *finished[i].finishedAtTime
		}
		tj := finished[j].startedAtTime
		if finished[j].finishedAtTime != nil {
			tj = *finished[j].finishedAtTime
		}
		return ti.After(tj)
	})

	if len(live) > activityMaxLiveItems {
		live = live[:activityMaxLiveItems]
	}
	if len(finished) > activityMaxFinishedItems {
		finished = finished[:activityMaxFinishedItems]
	}

	items := make([]ActivityItem, 0, len(waiting)+len(live)+len(finished))
	items = append(items, waiting...)
	items = append(items, live...)
	items = append(items, finished...)

	pollAfterMs := 15000
	if len(live)+len(waiting) > 0 {
		pollAfterMs = 3000
	}

	resp := ActivityResponse{
		ServerTime:    now.Format(time.RFC3339Nano),
		WindowSeconds: windowSeconds,
		PollAfterMs:   pollAfterMs,
		RunningCount:  len(live),
		NeedsOKCount:  len(waiting),
		Items:         items,
		Assistant:     loadAssistantPresence(ctx, user),
	}
	payload, err := json.Marshal(resp)
	if err != nil {
		WriteError(w, http.StatusInternalServerError, "encode_error", "Failed encoding activity response")
		return
	}

	activityCacheMu.Lock()
	// Bound cache map size defensively.
	if len(activityResponseCache) > 256 {
		clear(activityResponseCache)
	}
	activityResponseCache[cacheKey] = activityCacheEntry{
		expiresAt: now.Add(activityCacheTTL),
		payload:   payload,
	}
	activityCacheMu.Unlock()

	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(payload)
}

// GetScanRunState answers GET /scans/{tool}/{scan_id}/state (4.4.7).
func GetScanRunState(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	initActivitySQL()

	ctx := r.Context()
	user := AuthUserFromContext(ctx)
	if user == nil {
		WriteError(w, http.StatusUnauthorized, "unauthenticated", "Authentication required")
		return
	}

	vars := mux.Vars(r)
	tool := strings.TrimSpace(vars["tool"])
	scanID := strings.TrimSpace(vars["scan_id"])

	kind, ok := ScanKindByKey(tool)
	if !ok {
		WriteError(w, http.StatusBadRequest, "unknown_tool",
			fmt.Sprintf("Unknown scan tool %q. Known tools: %s.", tool, strings.Join(ScanKindKeys(), ", ")))
		return
	}

	var row activityRawRow
	if kind.MemoryOnly {
		if kind.Key != "detected_flow_run" {
			WriteError(w, http.StatusNotFound, "not_found", "Run not found")
			return
		}
		memRow, found := detectedFlowRuns.activityItem(scanID)
		if !found {
			WriteError(w, http.StatusNotFound, "not_found", "Run not found")
			return
		}
		enriched := enrichMemoryActivityRows(ctx, []detectedFlowActivityRow{memRow})
		row = enriched[0]
	} else {
		if _, err := uuid.Parse(scanID); err != nil {
			WriteError(w, http.StatusBadRequest, "invalid_scan_id", "scan_id must be a valid UUID")
			return
		}
		if dbPool == nil || kind.Table == "" {
			WriteError(w, http.StatusNotFound, "not_found", "Run not found")
			return
		}
		q := buildSingleKindStateSQL(kind)
		var err error
		row, err = scanActivityRawRow(dbPool.QueryRow(ctx, q, scanID))
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				WriteError(w, http.StatusNotFound, "not_found", "Run not found")
				return
			}
			log.Printf("[ERROR] GET /scans/%s/%s/state query failed: %v", kind.Key, scanID, err)
			WriteError(w, http.StatusInternalServerError, "db_error", "Failed loading scan state")
			return
		}
	}

	// Defense-in-depth access check.
	if row.ScopeTargetID == "" {
		if !user.IsAdmin() {
			WriteError(w, http.StatusForbidden, "target_access_denied", "Only an admin can open a run that has no scope target")
			return
		}
	} else {
		allowed, _, _, cerr := CanAccessScopeTarget(ctx, user, row.ScopeTargetID, false)
		if cerr != nil {
			if errors.Is(cerr, pgx.ErrNoRows) && user.IsAdmin() {
				allowed = true
			} else {
				WriteTargetLookupFailed(w, cerr)
				return
			}
		}
		if !allowed {
			WriteError(w, http.StatusForbidden, "target_access_denied", "You do not have access to this scope target")
			return
		}
	}

	autoScanHasLiveChild := false
	if kind.Key == "auto_scan" && dbPool != nil {
		_ = dbPool.QueryRow(ctx, autoScanLiveChildSQL, scanID).Scan(&autoScanHasLiveChild)
	}

	canWrite := func(targetID string) bool {
		if targetID == "" {
			return user.IsAdmin()
		}
		allowed, _, _, cerr := CanAccessScopeTarget(ctx, user, targetID, true)
		return cerr == nil && allowed
	}

	item, _ := buildActivityItem(ctx, time.Now().UTC(), user, kind, row, autoScanHasLiveChild, canWrite)
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(map[string]interface{}{
		"item": item,
	})
}

// QueryLatestRunsByTarget returns the newest run per scope target across every non-memory,
// non-aggregate scan kind in the registry, filtered by allowedIDs (nil means admin / all).
func QueryLatestRunsByTarget(ctx context.Context, allowedIDs map[string]bool) map[string]LatestTargetRun {
	initActivitySQL()
	out := map[string]LatestTargetRun{}
	if dbPool == nil || latestRunsQuerySQL == "" {
		return out
	}
	rows, err := dbPool.Query(ctx, latestRunsQuerySQL)
	if err != nil {
		log.Printf("[WARN] scope target metrics (latest_runs): %v", err)
		return out
	}
	defer rows.Close()
	for rows.Next() {
		var targetID, kind, rawStatus string
		var startedAt time.Time
		var finishedAt sql.NullTime
		if rows.Scan(&targetID, &kind, &rawStatus, &startedAt, &finishedAt) != nil {
			continue
		}
		if targetID == "" || (allowedIDs != nil && !allowedIDs[targetID]) {
			continue
		}
		entry := LatestTargetRun{
			Kind:      kind,
			Status:    rawStatus,
			StartedAt: startedAt.UTC().Format(time.RFC3339),
		}
		if finishedAt.Valid {
			f := finishedAt.Time.UTC().Format(time.RFC3339)
			entry.FinishedAt = &f
		}
		out[targetID] = entry
	}
	return out
}
