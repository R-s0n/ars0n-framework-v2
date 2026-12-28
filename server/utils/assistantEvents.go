package utils

import (
	"cmp"
	"context"
	"encoding/json"
	"log"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
)

const (
	assistantEventsKeep          = 20000
	assistantEventsPruneEvery    = 500
	assistantEventsDefaultLimit  = 60
	assistantEventsMaxLimit      = 200
	assistantPresenceWindow      = time.Minute
	assistantRunningAbandonAfter = 15 * time.Minute
)

// AssistantEvent is one tool call an AI assistant made through the MCP server.
type AssistantEvent struct {
	ID          int64                `json:"id"`
	Client      string               `json:"client"`
	User        string               `json:"user"`
	You         bool                 `json:"you"`
	Tool        string               `json:"tool"`
	Action      string               `json:"action"`
	Detail      string               `json:"detail"`
	Status      string               `json:"status"`
	Error       string               `json:"error,omitempty"`
	DurationMs  *int                 `json:"duration_ms"`
	StartedAt   string               `json:"started_at"`
	FinishedAt  *string              `json:"finished_at"`
	ScopeTarget *ActivityScopeTarget `json:"scope_target"`
}

// AssistantPresence says that an assistant is at work right now.
type AssistantPresence struct {
	Client        string  `json:"client"`
	LastEventAt   string  `json:"last_event_at"`
	ScopeTargetID *string `json:"scope_target_id"`
}

// assistantEventInput is what the MCP server sends. It sends a call once when it starts and once
// when it ends, with the same call_id.
type assistantEventInput struct {
	CallID        string `json:"call_id"`
	Tool          string `json:"tool"`
	Action        string `json:"action"`
	Detail        string `json:"detail"`
	ScopeTargetID string `json:"scope_target_id"`
	RuleID        string `json:"rule_id"`
	Status        string `json:"status"`
	Error         string `json:"error"`
	DurationMs    *int   `json:"duration_ms"`
}

var assistantToolNameRE = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)
var assistantActionRE = regexp.MustCompile(`^[A-Za-z0-9_ -]{0,64}$`)
var assistantEventCount atomic.Int64

// cleanEventText keeps one line of printable text, at most n characters.
func cleanEventText(s string, n int) string {
	s = strings.Join(strings.FieldsFunc(s, func(r rune) bool { return r < 32 || r == 127 || r == ' ' || r == '\u2028' || r == '\u2029' }), " ")
	if !utf8.ValidString(s) {
		s = strings.ToValidUTF8(s, "")
	}
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	return string([]rune(s)[:n-1]) + "…"
}

// RecordAssistantEvent answers POST /assistant/events. Only a Bearer token may call it, and it only
// ever writes the caller's own row, so a read-only assistant is recorded too.
func RecordAssistantEvent(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	ctx := r.Context()
	user := AuthUserFromContext(ctx)
	if user == nil {
		WriteError(w, http.StatusUnauthorized, "unauthenticated", "Authentication required")
		return
	}
	if user.AuthMethod != "token" || user.TokenClientType == "extension" {
		WriteError(w, http.StatusForbidden, "token_required", "Only the MCP server records assistant events")
		return
	}
	var in assistantEventInput
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&in); err != nil {
		WriteError(w, http.StatusBadRequest, "invalid_body", "Body must be JSON")
		return
	}
	callID, err := uuid.Parse(in.CallID)
	if err != nil || !assistantToolNameRE.MatchString(in.Tool) || !assistantActionRE.MatchString(in.Action) {
		WriteError(w, http.StatusBadRequest, "invalid_event", "call_id, tool and action must be valid")
		return
	}
	if in.Status != "running" && in.Status != "ok" && in.Status != "error" {
		WriteError(w, http.StatusBadRequest, "invalid_status", "status must be running, ok or error")
		return
	}
	if dbPool == nil {
		WriteError(w, http.StatusServiceUnavailable, "db_unavailable", "Database is not available")
		return
	}
	// A call that switches off or deletes a scope rule names only its id. The list shows what the rule says
	// and on which target. A rule that is gone by now was looked up when the call started.
	rule := ""
	if id, perr := uuid.Parse(in.RuleID); perr == nil {
		var target string
		_ = dbPool.QueryRow(ctx, `SELECT canonical, scope_target_id::text FROM scope_rules WHERE id = $1`, id.String()).Scan(&rule, &target)
		in.ScopeTargetID = cmp.Or(target, in.ScopeTargetID)
	}
	// A target the caller cannot open is dropped, not refused: the call itself was still made.
	var targetID *string
	if id, perr := uuid.Parse(in.ScopeTargetID); perr == nil {
		if ok, _, _, aerr := CanAccessScopeTarget(ctx, user, id.String(), false); aerr == nil && ok {
			targetID = strPtrIfNonEmpty(id.String())
		}
	}
	if targetID != nil {
		in.Detail = cmp.Or(rule, in.Detail)
	}
	finished := in.Status != "running"
	if in.DurationMs != nil && (*in.DurationMs < 0 || !finished) {
		in.DurationMs = nil
	}
	_, err = dbPool.Exec(ctx, `
		INSERT INTO assistant_events (call_id, user_id, token_id, client, tool, action, detail, scope_target_id, status, error, duration_ms, finished_at)
		VALUES ($1, NULLIF($2, '')::uuid, NULLIF($3, '')::uuid,
			COALESCE((SELECT name FROM api_tokens WHERE id = NULLIF($3, '')::uuid), ''),
			$4, $5, $6, $7::uuid, $8, $9, $10, CASE WHEN $11 THEN NOW() END)
		ON CONFLICT (call_id) DO UPDATE SET
			status = EXCLUDED.status, error = EXCLUDED.error, duration_ms = EXCLUDED.duration_ms, finished_at = EXCLUDED.finished_at,
			scope_target_id = COALESCE(assistant_events.scope_target_id, EXCLUDED.scope_target_id)
		WHERE assistant_events.status = 'running' AND assistant_events.user_id IS NOT DISTINCT FROM EXCLUDED.user_id`,
		callID.String(), user.ID, user.TokenID, in.Tool, in.Action, cleanEventText(in.Detail, 200), targetID,
		in.Status, cleanEventText(in.Error, 300), in.DurationMs, finished)
	if err != nil {
		log.Printf("[WARN] assistant event not stored: %v", err)
		WriteError(w, http.StatusInternalServerError, "db_error", "Failed storing the event")
		return
	}
	if assistantEventCount.Add(1)%assistantEventsPruneEvery == 0 {
		go pruneAssistantEvents(context.WithoutCancel(ctx))
	}
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(`{"ok":true}`))
}

func pruneAssistantEvents(ctx context.Context) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if _, err := dbPool.Exec(ctx, `DELETE FROM assistant_events WHERE id <= (SELECT MAX(id) FROM assistant_events) - $1::bigint`, assistantEventsKeep); err != nil {
		log.Printf("[WARN] assistant event cleanup failed: %v", err)
	}
}

// assistantVisibleSQL limits events to the caller's own, plus those on targets they can open. An
// admin sees all of them. $1 is the user, $2 whether they are an admin.
const assistantVisibleSQL = `($2 OR e.user_id = $1::uuid OR (e.scope_target_id IS NOT NULL AND (
		COALESCE(st.visibility, 'workspace') = 'workspace' OR st.created_by = $1::uuid
		OR EXISTS (SELECT 1 FROM scope_target_members m WHERE m.scope_target_id = st.id AND m.user_id = $1::uuid))))`

// GetAssistantEvents answers GET /assistant/events, newest first. before is the id of the oldest
// event already shown.
func GetAssistantEvents(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	ctx := r.Context()
	user := AuthUserFromContext(ctx)
	if user == nil {
		WriteError(w, http.StatusUnauthorized, "unauthenticated", "Authentication required")
		return
	}
	q := r.URL.Query()
	limit := assistantEventsDefaultLimit
	if n, err := strconv.Atoi(q.Get("limit")); err == nil && n > 0 {
		limit = min(n, assistantEventsMaxLimit)
	}
	before, _ := strconv.ParseInt(q.Get("before"), 10, 64)
	target := strings.TrimSpace(q.Get("scope_target_id"))
	if target != "" {
		if _, err := uuid.Parse(target); err != nil {
			WriteError(w, http.StatusBadRequest, "invalid_scope_target_id", "scope_target_id must be a valid UUID")
			return
		}
	}
	events := []AssistantEvent{}
	hasMore := false
	if dbPool != nil {
		rows, err := dbPool.Query(ctx, `
			SELECT e.id, e.client, COALESCE(u.display_name, ''), COALESCE(e.user_id::text, ''), e.tool, e.action, e.detail,
				CASE WHEN e.status = 'running' AND e.created_at < NOW() - make_interval(secs => $3) THEN 'error' ELSE e.status END,
				CASE WHEN e.status = 'running' AND e.created_at < NOW() - make_interval(secs => $3) THEN 'No answer was recorded.' ELSE e.error END,
				e.duration_ms, e.created_at, e.finished_at,
				COALESCE(st.id::text, ''), COALESCE(st.scope_target, ''), COALESCE(st.type, ''), COALESCE(st.visibility, 'workspace')
			FROM assistant_events e
			LEFT JOIN scope_targets st ON st.id = e.scope_target_id
			LEFT JOIN users u ON u.id = e.user_id
			WHERE `+assistantVisibleSQL+`
			  AND ($4::bigint = 0 OR e.id < $4) AND ($5 = '' OR e.scope_target_id = NULLIF($5, '')::uuid)
			ORDER BY e.id DESC LIMIT $6`,
			user.ID, user.IsAdmin(), assistantRunningAbandonAfter.Seconds(), before, target, limit+1)
		if err != nil {
			log.Printf("[ERROR] GET /assistant/events query failed: %v", err)
			WriteError(w, http.StatusInternalServerError, "db_error", "Failed loading assistant events")
			return
		}
		defer rows.Close()
		for rows.Next() {
			var e AssistantEvent
			var userID string
			var st ActivityScopeTarget
			var visibility string
			var created time.Time
			var finished *time.Time
			if err := rows.Scan(&e.ID, &e.Client, &e.User, &userID, &e.Tool, &e.Action, &e.Detail, &e.Status, &e.Error,
				&e.DurationMs, &created, &finished, &st.ID, &st.Name, &st.Type, &visibility); err != nil {
				log.Printf("[WARN] GET /assistant/events row skipped: %v", err)
				continue
			}
			e.You = userID != "" && userID == user.ID
			e.StartedAt = created.UTC().Format(time.RFC3339Nano)
			if finished != nil {
				f := finished.UTC().Format(time.RFC3339Nano)
				e.FinishedAt = &f
			}
			if st.ID != "" {
				st.Restricted = strings.EqualFold(visibility, "restricted")
				e.ScopeTarget = &st
			}
			events = append(events, e)
		}
		if err := rows.Err(); err != nil {
			WriteError(w, http.StatusInternalServerError, "db_error", "Failed loading assistant events")
			return
		}
	}
	if len(events) > limit {
		events, hasMore = events[:limit], true
	}
	_ = json.NewEncoder(w).Encode(map[string]any{
		"server_time": time.Now().UTC().Format(time.RFC3339Nano),
		"events":      events,
		"has_more":    hasMore,
		"assistant":   loadAssistantPresence(ctx, user),
	})
}

// loadAssistantPresence returns the latest event of the last minute, or nil when it is quiet.
func loadAssistantPresence(ctx context.Context, user *AuthUser) *AssistantPresence {
	if dbPool == nil || user == nil {
		return nil
	}
	var p AssistantPresence
	var last time.Time
	err := dbPool.QueryRow(ctx, `
		SELECT e.client, GREATEST(e.created_at, e.finished_at), e.scope_target_id::text
		FROM assistant_events e LEFT JOIN scope_targets st ON st.id = e.scope_target_id
		WHERE `+assistantVisibleSQL+` AND (e.finished_at > NOW() - make_interval(secs => $3) OR e.created_at > NOW() - make_interval(secs => $3)
			OR (e.status = 'running' AND e.created_at > NOW() - make_interval(secs => $4)))
		ORDER BY e.id DESC LIMIT 1`,
		user.ID, user.IsAdmin(), assistantPresenceWindow.Seconds(), assistantRunningAbandonAfter.Seconds()).Scan(&p.Client, &last, &p.ScopeTargetID)
	if err != nil {
		return nil
	}
	p.LastEventAt = last.UTC().Format(time.RFC3339Nano)
	return &p
}
