package utils

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/gorilla/mux"
	"github.com/jackc/pgx/v5"
)

// RequestPayload represents the request body for creating a scope target
type RequestPayload struct {
	Type        string `json:"type"`
	Mode        string `json:"mode"`
	ScopeTarget string `json:"scope_target"`
	Active      bool   `json:"active"`
	Visibility  string `json:"visibility,omitempty"`
	WorkflowID  string `json:"workflow_id,omitempty"`
	// WholeDomain opens every host of a URL target's domain, not only its own.
	WholeDomain bool `json:"whole_domain,omitempty"`
	// ConfirmWholeDomain is the domain, sent by an assistant once the user agreed to it.
	ConfirmWholeDomain string `json:"confirm_whole_domain,omitempty"`
}

// ResponsePayload represents the response for reading scope targets
type ResponsePayload struct {
	ID              string    `json:"id"`
	Type            string    `json:"type"`
	ScopeTarget     string    `json:"scope_target"`
	Active          bool      `json:"active"`
	Visibility      string    `json:"visibility,omitempty"`
	CreatedBy       string    `json:"created_by,omitempty"`
	CreatedAt       time.Time `json:"created_at"`
	ParentID        *string   `json:"parent_id,omitempty"`
	WorkflowID      *string   `json:"workflow_id,omitempty"`
	WholeDomain     bool      `json:"whole_domain"`
	OtherHosts      []string  `json:"other_hosts,omitempty"`  // more addresses of the same server
	AskForHost      string    `json:"ask_for_host,omitempty"` // the name the server has to be asked for
	SignInHost      string    `json:"sign_in_host,omitempty"` // where its page sends the browser to sign in
	AccessRole      string    `json:"access_role,omitempty"`
	CanManageAccess bool      `json:"can_manage_access"`
}

// ScanSummary represents a summary of a scan
type ScanSummary struct {
	ID        string    `json:"id"`
	ScanID    string    `json:"scan_id"`
	Domain    string    `json:"domain"`
	Status    string    `json:"status"`
	Result    string    `json:"result"`
	Error     string    `json:"error"`
	StdOut    string    `json:"stdout"`
	StdErr    string    `json:"stderr"`
	Command   string    `json:"command"`
	ExecTime  string    `json:"execution_time"`
	CreatedAt time.Time `json:"created_at"`
	ScanType  string    `json:"scan_type"`
}

// CreateScopeTarget handles the creation of a new scope target
func CreateScopeTarget(w http.ResponseWriter, r *http.Request) {
	var payload RequestPayload
	if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
		http.Error(w, "Invalid request body", http.StatusBadRequest)
		return
	}

	rawType := strings.TrimSpace(payload.Type)
	switch strings.ToLower(rawType) {
	case "company":
		payload.Type = "Company"
	case "wildcard":
		payload.Type = "Wildcard"
	case "url":
		payload.Type = "URL"
	default:
		if rawType == "" {
			http.Error(w, "Target type is required. Supported types are Company, Wildcard, and URL.", http.StatusBadRequest)
		} else {
			http.Error(w, "Target type "+rawType+" is not supported yet. Supported types are Company, Wildcard, and URL.", http.StatusBadRequest)
		}
		return
	}

	value, valueErr := NormalizeScopeTargetValue(payload.Type, payload.ScopeTarget)
	if valueErr != nil {
		http.Error(w, valueErr.Error(), http.StatusBadRequest)
		return
	}
	payload.ScopeTarget = value

	// MODE IS DEFAULTED AND VALIDATED HERE rather than being passed through untouched.
	//
	// The column carries CHECK (mode IN ('Passive','Active')), and this handler used to forward
	// whatever it was given. A caller that omitted mode sent the empty string and a caller that sent
	// anything else sent that, and both violated the constraint, so every such request became a bare
	// HTTP 500 with the real reason visible only in the API container's log. The MCP tool documented
	// the values as "bb" and "pentest", which meant adding a target through the MCP server failed
	// 100 percent of the time in a way that looked like a server fault rather than a bad argument.
	mode := strings.TrimSpace(payload.Mode)
	switch strings.ToLower(mode) {
	case "":
		// Passive is the safe default: it is what the UI creates by default, and a target that
		// silently began active scanning because a field was omitted would be a worse surprise.
		mode = "Passive"
	case "passive":
		mode = "Passive"
	case "active":
		mode = "Active"
	default:
		http.Error(w, "mode must be Passive or Active, got "+payload.Mode, http.StatusBadRequest)
		return
	}

	visibility := strings.ToLower(strings.TrimSpace(payload.Visibility))
	if visibility == "" {
		visibility = "workspace"
	}
	if visibility != "workspace" && visibility != "restricted" {
		http.Error(w, "visibility must be workspace or restricted", http.StatusBadRequest)
		return
	}

	if payload.WholeDomain {
		if payload.Type != "URL" {
			http.Error(w, "whole_domain is for URL targets. A Wildcard target covers its domain already.", http.StatusBadRequest)
			return
		}
		if !mayIncludeWholeDomain(w, r, payload.ScopeTarget, payload.ConfirmWholeDomain) {
			return
		}
	}

	user := AuthUserFromContext(r.Context())
	createdBy := ""
	if user != nil {
		createdBy = user.ID
	}

	wfID := strings.TrimSpace(payload.WorkflowID)
	if wfID != "" {
		var wfBase string
		if err := dbPool.QueryRow(r.Context(), `SELECT base FROM custom_workflows WHERE id = $1`, wfID).Scan(&wfBase); err != nil {
			http.Error(w, "Selected workflow was not found", http.StatusBadRequest)
			return
		}
		if !strings.EqualFold(wfBase, strings.TrimSpace(payload.Type)) {
			http.Error(w, "Selected workflow does not match target type", http.StatusBadRequest)
			return
		}
	}

	newID, exists, err := insertScopeTarget(r.Context(), user, newScopeTarget{
		Type:       payload.Type,
		Mode:       mode,
		Value:      payload.ScopeTarget,
		Active:     payload.Active,
		Visibility: visibility,
		CreatedBy:  createdBy,
		WorkflowID: wfID,

		WholeDomain: payload.WholeDomain,
	})
	if exists {
		http.Error(w, payload.ScopeTarget+" is already in your target list. Open it from Scope targets.", http.StatusConflict)
		return
	}
	if err != nil {
		log.Printf("Error inserting into database: %v", err)
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}
	if createdBy != "" && payload.Active {
		_, _ = dbPool.Exec(r.Context(), `
			INSERT INTO user_preferences (user_id, active_scope_target_id, updated_at)
			VALUES ($1, $2, NOW())
			ON CONFLICT (user_id) DO UPDATE SET active_scope_target_id = EXCLUDED.active_scope_target_id, updated_at = NOW()
		`, createdBy, newID)
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	json.NewEncoder(w).Encode(map[string]interface{}{
		"id":         newID,
		"visibility": visibility,
		"message":    "Request saved successfully",
	})
}

// newScopeTarget is a row for the target list. CreatedBy becomes its owner, unless AccessFrom already
// gives them a role. CreatedBy, ParentID, WorkflowID and AccessFrom may be empty.
type newScopeTarget struct {
	Type       string
	Mode       string
	Value      string
	Active     bool
	Visibility string
	CreatedBy  string
	ParentID   string
	WorkflowID string
	AccessFrom string // a target whose members get the same access to this one

	WholeDomain bool // a URL target that covers every host of its domain
	Addresses   targetAddresses
}

// mayIncludeWholeDomain answers the request and returns false when a URL target has no domain to include,
// or when an assistant asks for it without the user's yes.
func mayIncludeWholeDomain(w http.ResponseWriter, r *http.Request, target, confirmed string) bool {
	host := hostFromScopeTarget(target)
	domain := WholeDomainOf(host)
	if domain == "" {
		http.Error(w, host+" has no domain of its own to include. Allow single hosts instead.", http.StatusBadRequest)
		return false
	}
	if fromAssistant(r.Context()) && !strings.EqualFold(strings.TrimSpace(confirmed), domain) {
		askTheUserFirst(w, "This lets tools send requests to every host of "+domain+
			", also to hosts nobody has seen yet.", "confirm_whole_domain", domain)
		return false
	}
	return true
}

func (t newScopeTarget) insert(ctx context.Context, tx pgx.Tx) (id string, err error) {
	others := t.Addresses.OtherHosts
	if others == nil {
		others = []string{}
	}
	if err = tx.QueryRow(ctx, `
		INSERT INTO scope_targets (type, mode, scope_target, active, created_by, visibility, parent_id, workflow_id, whole_domain,
		                           other_hosts, ask_for_host, sign_in_host)
		VALUES ($1, $2, $3, $4, NULLIF($5, '')::uuid, $6, NULLIF($7, '')::uuid, NULLIF($8, '')::uuid, $9, $10, $11, $12)
		RETURNING id::text`,
		t.Type, t.Mode, t.Value, t.Active, t.CreatedBy, t.Visibility, t.ParentID, t.WorkflowID, t.WholeDomain,
		others, t.Addresses.AskFor, t.Addresses.SignInHost).Scan(&id); err != nil {
		return "", err
	}
	if err = markSignInHost(ctx, tx, id, t.Addresses.SignInHost); err != nil {
		return "", fmt.Errorf("mark the sign-in host: %w", err)
	}
	if t.AccessFrom != "" {
		if _, err = tx.Exec(ctx, `
			INSERT INTO scope_target_members (scope_target_id, user_id, access_role, granted_by)
			SELECT $1::uuid, user_id, access_role, COALESCE(granted_by, NULLIF($3, '')::uuid)
			  FROM scope_target_members
			 WHERE scope_target_id = $2::uuid`, id, t.AccessFrom, t.CreatedBy); err != nil {
			return "", fmt.Errorf("copy the members of %s: %w", t.AccessFrom, err)
		}
	}
	if t.CreatedBy != "" {
		if _, err = tx.Exec(ctx, `
			INSERT INTO scope_target_members (scope_target_id, user_id, access_role, granted_by)
			VALUES ($1, $2, 'owner', $2)
			ON CONFLICT (scope_target_id, user_id) DO NOTHING`, id, t.CreatedBy); err != nil {
			return "", fmt.Errorf("add the owner: %w", err)
		}
	}
	return id, nil
}

// insertScopeTarget adds t unless the caller can already see a target of the same type and value.
// A copy hidden from the caller does not count: saying it exists would reveal it.
func insertScopeTarget(ctx context.Context, user *AuthUser, t newScopeTarget) (id string, exists bool, err error) {
	tx, err := dbPool.Begin(ctx)
	if err != nil {
		return "", false, err
	}
	defer tx.Rollback(ctx)

	matchKey := strings.ToLower
	if t.Type == "URL" {
		matchKey = normalizeURLMatchKey
	}
	wanted := matchKey(t.Value)
	// Two adds of one value sent together (a double click, two open tabs) take turns here.
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1::text, 0))`,
		"scope_target:"+t.Type+":"+wanted); err != nil {
		return "", false, err
	}
	userID, seesAll := "", true
	if user != nil {
		userID, seesAll = user.ID, user.IsAdmin()
	}
	rows, err := tx.Query(ctx, `
		SELECT st.scope_target FROM scope_targets st
		 WHERE st.type = $1
		   AND ($3
		        OR COALESCE(st.visibility, 'workspace') = 'workspace'
		        OR st.created_by::text = $2
		        OR EXISTS (SELECT 1 FROM scope_target_members m
		                    WHERE m.scope_target_id = st.id AND m.user_id::text = $2))`,
		t.Type, userID, seesAll)
	if err != nil {
		return "", false, err
	}
	visible, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return "", false, err
	}
	for _, value := range visible {
		if matchKey(value) == wanted {
			return "", true, nil
		}
	}
	if id, err = t.insert(ctx, tx); err != nil {
		return "", false, err
	}
	return id, false, tx.Commit(ctx)
}

// ReadScopeTarget retrieves scope targets visible to the authenticated user and resolves the
// active target from per-user preferences so concurrent teammates do not overwrite each other.
func ReadScopeTarget(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	user := AuthUserFromContext(ctx)

	var prefActiveID sql.NullString
	if user != nil && user.ID != "" {
		_ = dbPool.QueryRow(ctx, `SELECT active_scope_target_id::text FROM user_preferences WHERE user_id = $1`, user.ID).Scan(&prefActiveID)
	}

	var (
		rows interface {
			Next() bool
			Scan(dest ...any) error
			Close()
		}
		err error
	)
	if user != nil && !user.IsAdmin() {
		rows, err = dbPool.Query(ctx, `
			SELECT st.id::text, st.type, st.scope_target, st.active,
			       COALESCE(st.visibility, 'workspace'), COALESCE(st.created_by::text, ''),
			       st.created_at,
			       st.parent_id::text,
			       st.workflow_id::text,
			       st.whole_domain, st.other_hosts, st.ask_for_host, st.sign_in_host,
			       COALESCE(m.access_role, '')
			  FROM scope_targets st
			  LEFT JOIN scope_target_members m ON m.scope_target_id = st.id AND m.user_id = $1
			 WHERE COALESCE(st.visibility, 'workspace') = 'workspace'
			    OR st.created_by = $1
			    OR m.user_id IS NOT NULL
			 ORDER BY st.created_at ASC
		`, user.ID)
	} else {
		var uidParam interface{}
		if user != nil && user.ID != "" {
			uidParam = user.ID
		}
		rows, err = dbPool.Query(ctx, `
			SELECT st.id::text, st.type, st.scope_target, st.active,
			       COALESCE(st.visibility, 'workspace'), COALESCE(st.created_by::text, ''),
			       st.created_at,
			       st.parent_id::text,
			       st.workflow_id::text,
			       st.whole_domain, st.other_hosts, st.ask_for_host, st.sign_in_host,
			       COALESCE(m.access_role, '')
			  FROM scope_targets st
			  LEFT JOIN scope_target_members m ON m.scope_target_id = st.id AND m.user_id = $1
			 ORDER BY st.created_at ASC
		`, uidParam)
	}
	if err != nil {
		log.Printf("Error querying database: %v", err)
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}
	defer rows.Close()

	var results = []ResponsePayload{}
	for rows.Next() {
		var res ResponsePayload
		var parentID sql.NullString
		var workflowID sql.NullString
		var memberRole string
		if err := rows.Scan(&res.ID, &res.Type, &res.ScopeTarget, &res.Active, &res.Visibility, &res.CreatedBy, &res.CreatedAt, &parentID, &workflowID, &res.WholeDomain,
			&res.OtherHosts, &res.AskForHost, &res.SignInHost, &memberRole); err != nil {
			log.Printf("Error scanning row: %v", err)
			http.Error(w, "Internal Server Error", http.StatusInternalServerError)
			return
		}
		if parentID.Valid && parentID.String != "" {
			v := parentID.String
			res.ParentID = &v
		}
		if workflowID.Valid && workflowID.String != "" {
			v := workflowID.String
			res.WorkflowID = &v
		}
		if prefActiveID.Valid && prefActiveID.String != "" {
			res.Active = (res.ID == prefActiveID.String)
		}
		if user != nil {
			isCreator := res.CreatedBy != "" && res.CreatedBy == user.ID
			switch {
			case isCreator || memberRole == "owner":
				res.AccessRole = "owner"
				res.CanManageAccess = true
			case user.IsAdmin():
				res.AccessRole = "admin"
				res.CanManageAccess = true
			case memberRole != "":
				res.AccessRole = memberRole
			default:
				res.AccessRole = "editor"
			}
		}
		results = append(results, res)
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	json.NewEncoder(w).Encode(results)
}

// DeleteScopeTarget stops any active scans or auto-scan sessions for the target, then deletes it.
func DeleteScopeTarget(w http.ResponseWriter, r *http.Request) {
	vars := mux.Vars(r)
	id := vars["id"]
	if id == "" {
		http.Error(w, "ID is required in the path", http.StatusBadRequest)
		return
	}

	ctx := r.Context()
	if user := AuthUserFromContext(ctx); user != nil {
		canManage, adminOverride, err := CanManageScopeTargetAccess(ctx, user, id)
		if err != nil {
			http.Error(w, "Scope target not found", http.StatusNotFound)
			return
		}
		if !canManage {
			WriteError(w, http.StatusForbidden, "forbidden", "Only the target creator or an admin can delete a scope target")
			return
		}
		if adminOverride {
			RecordSecurityAudit(ctx, user.ID, "target_deleted_admin_override", "scope_target", id, ClientIPFromRequest(r), nil)
		}
	}

	// 1. Cancel any registered in-process scans and kill their tagged container processes.
	signalled := CancelScanRunsForTarget(id, ErrTargetDeleted)

	// 2. Mark running auto-scans and cooperative scans cancelled so background loops stop cleanly
	// before CASCADE removes the scope_targets row.
	_, _ = dbPool.Exec(ctx, `UPDATE auto_scan_state SET is_cancelled = TRUE WHERE scope_target_id = $1`, id)
	_, _ = dbPool.Exec(ctx, `UPDATE auto_scan_sessions SET status = 'cancelled', ended_at = NOW() WHERE scope_target_id = $1 AND status IN ('pending','running','paused')`, id)
	_, _ = dbPool.Exec(ctx, `UPDATE metadata_scans SET cancel_requested = TRUE, status = 'cancelled' WHERE scope_target_id = $1 AND status IN ('pending','running')`, id)
	_, _ = dbPool.Exec(ctx, `UPDATE vector_scans SET cancel_requested = TRUE WHERE scope_target_id = $1 AND status = 'running'`, id)

	// 3. Best-effort kill of any active CancelFlip scan containers tagged for this target.
	killCtx, killCancel := context.WithTimeout(context.Background(), 15*time.Second)
	for _, kind := range ScanKinds() {
		if kind.Cancel != CancelFlip || kind.MemoryOnly || kind.Aggregate || kind.Table == "" {
			continue
		}
		rows, qerr := dbPool.Query(killCtx,
			fmt.Sprintf(`SELECT %s::text FROM %s WHERE %s = $1 AND %s IN ('pending','queued','starting','running','processing')`,
				kind.idCol(), kind.Table, kind.targetCol(), kind.statusCol()), id)
		if qerr != nil {
			continue
		}
		var activeIDs []string
		for rows.Next() {
			var sid string
			if rows.Scan(&sid) == nil && sid != "" {
				activeIDs = append(activeIDs, sid)
			}
		}
		rows.Close()
		for _, sid := range activeIDs {
			_, _ = dbPool.Exec(killCtx,
				fmt.Sprintf(`UPDATE %s SET %s = 'cancelled', %s = 'Scope target deleted' WHERE %s = $1::uuid`,
					kind.Table, kind.statusCol(), kind.errorCol(), kind.idCol()), sid)
			if len(kind.Containers) > 0 || kind.UsesImage {
				_, _ = stopKindTaggedOnce(killCtx, kind, sid)
			}
			signalled++
		}
	}
	killCancel()

	query := `DELETE FROM scope_targets WHERE id = $1`
	tag, err := dbPool.Exec(ctx, query, id)
	if err != nil {
		log.Printf("Error deleting scope target %s from database: %v", id, err)
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}
	if tag.RowsAffected() == 0 {
		http.Error(w, "Scope target not found", http.StatusNotFound)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	json.NewEncoder(w).Encode(map[string]interface{}{
		"message":           "Scope target deleted successfully",
		"cancelled_runners": signalled,
	})
}

// ActivateScopeTarget sets the active scope target per authenticated user (in user_preferences)
// so collaborating users never overwrite each other's active target view.
func ActivateScopeTarget(w http.ResponseWriter, r *http.Request) {
	vars := mux.Vars(r)
	id := vars["id"]
	if id == "" {
		http.Error(w, "ID is required in the path", http.StatusBadRequest)
		return
	}
	ctx := r.Context()
	var exists bool
	if err := dbPool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM scope_targets WHERE id = $1)`, id).Scan(&exists); err != nil || !exists {
		http.Error(w, "Scope target not found", http.StatusNotFound)
		return
	}

	if user := AuthUserFromContext(ctx); user != nil && user.ID != "" {
		_, err := dbPool.Exec(ctx, `
			INSERT INTO user_preferences (user_id, active_scope_target_id, updated_at)
			VALUES ($1, $2, NOW())
			ON CONFLICT (user_id) DO UPDATE SET active_scope_target_id = EXCLUDED.active_scope_target_id, updated_at = NOW()
		`, user.ID, id)
		if err != nil {
			log.Printf("[ERROR] Failed to save active scope target preference: %v", err)
			http.Error(w, "Internal Server Error", http.StatusInternalServerError)
			return
		}
		WriteJSON(w, http.StatusOK, map[string]string{"message": "Scope target activated successfully"})
		return
	}

	// Fallback when called without user context (legacy unit tests).
	tx, err := dbPool.Begin(ctx)
	if err != nil {
		log.Printf("[ERROR] Failed to begin transaction: %v", err)
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}
	defer tx.Rollback(ctx)
	if _, err = tx.Exec(ctx, `UPDATE scope_targets SET active = false`); err != nil {
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}
	if _, err = tx.Exec(ctx, `UPDATE scope_targets SET active = true WHERE id = $1`, id); err != nil {
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}
	if err := tx.Commit(ctx); err != nil {
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}
	WriteJSON(w, http.StatusOK, map[string]string{"message": "Scope target activated successfully"})
}

// scanTableSource describes one scan table well enough for a single query and a single Scan call to
// read a ScanSummary out of it.
//
// The tables do not agree on their columns. The subdomain tools record a `domain`, the URL tools a
// `url`, the company tools a `company_name` or a `domains` array, and the parameter runners record
// no subject of their own because their targets come from a selection table rather than from a
// column on the run. A few tables predate stdout/stderr capture entirely. Naming the expression per
// table is what lets one loop read all of them.
type scanTableSource struct {
	table    string
	scanType string
	// SQL expressions, or "" where the table has no such column. Every non-empty one is coerced to
	// text and defaulted, so a NULL never aborts a row.
	subject  string
	scanID   string
	status   string
	result   string
	errText  string
	stdout   string
	stderr   string
	command  string
	execTime string
}

// standardScanTable describes a table carrying the original amass_scans column set, which is all but
// five of them.
func standardScanTable(table, scanType, subject string) scanTableSource {
	return scanTableSource{
		table:    table,
		scanType: scanType,
		subject:  subject,
		scanID:   "scan_id",
		status:   "status",
		result:   "result",
		errText:  "error",
		stdout:   "stdout",
		stderr:   "stderr",
		command:  "command",
		execTime: "execution_time",
	}
}

// selectQuery renders the one query shape every scan table is read with. A column the table does not
// have is selected as the empty string rather than dropped, because a run that recorded no stdout is
// still a run that happened and still has to appear in the list.
//
// Raw output is cut to its first characters unless withOutput is set. One finished run can have many
// megabytes, and this list has every run of every tool.
func (s scanTableSource) selectQuery(withOutput bool) string {
	text := func(expr string) string {
		if expr == "" {
			return "''"
		}
		return "COALESCE((" + expr + ")::text, '')"
	}
	output := func(expr string) string {
		if expr == "" || withOutput {
			return text(expr)
		}
		return text(textPreview(expr, 1000))
	}
	return "SELECT id::text, " + text(s.scanID) + ", " + text(s.subject) + ", " + text(s.status) +
		", " + output(s.result) + ", " + text(s.errText) + ", " + output(s.stdout) + ", " +
		output(s.stderr) + ", " + text(s.command) + ", " + text(s.execTime) + ", created_at FROM " +
		s.table + " WHERE scope_target_id = $1"
}

// subjectPreview keeps a multi-valued subject readable. nuclei_scans stores every target it was
// pointed at, which on a Wildcard target is a 10KB array, and this value sits inline beside every
// other scan in the list. The marker is part of the value because a silently cut string reads as the
// whole list.
func subjectPreview(expr string) string {
	return textPreview(expr, 200)
}

func textPreview(expr string, limit int) string {
	cast := "(" + expr + ")::text"
	return fmt.Sprintf("CASE WHEN length(%s) > %d THEN left(%s, %d) || ' ... [truncated]' ELSE %s END", cast, limit, cast, limit, cast)
}

// allScanTables is every table that records a scan run against a scope target.
//
// This list used to be three tables: amass, httpx and gau, all three of them Wildcard tools. Against
// the URL target http://10.0.0.18:3000, which had 17 completed runs spread across katana_url,
// linkfinder_url, waybackurls, gau_url, gospider_url, arjun and x8, /scopetarget/{id}/scans returned
// []. An empty array from an endpoint named "all scans" reads as "this target has never been
// scanned", so the one call that answers "what has already run here" said nothing had.
var allScanTables = []scanTableSource{
	// Wildcard subdomain discovery.
	standardScanTable("amass_scans", "amass", "domain"),
	standardScanTable("assetfinder_scans", "assetfinder", "domain"),
	standardScanTable("ctl_scans", "ctl", "domain"),
	standardScanTable("gau_scans", "gau", "domain"),
	standardScanTable("gospider_scans", "gospider", "domain"),
	standardScanTable("shuffledns_scans", "shuffledns", "domain"),
	standardScanTable("shufflednscustom_scans", "shuffledns_custom", "domain"),
	standardScanTable("subdomainizer_scans", "subdomainizer", "domain"),
	standardScanTable("subfinder_scans", "subfinder", "domain"),
	standardScanTable("sublist3r_scans", "sublist3r", "domain"),
	standardScanTable("cewl_scans", "cewl", "url"),

	// Wildcard live-host and enrichment passes.
	standardScanTable("httpx_scans", "httpx", "domain"),
	standardScanTable("metadata_scans", "metadata", "domain"),
	standardScanTable("nuclei_screenshots", "nuclei_screenshot", "domain"),
	standardScanTable("investigate_scans", "investigate", ""),

	// Company workflow.
	standardScanTable("amass_intel_scans", "amass_intel", "company_name"),
	standardScanTable("amass_enum_company_scans", "amass_enum_company", subjectPreview("domains")),
	standardScanTable("censys_company_scans", "censys_company", "company_name"),
	standardScanTable("cloud_enum_scans", "cloud_enum", "company_name"),
	standardScanTable("ctl_company_scans", "ctl_company", "company_name"),
	standardScanTable("dnsx_company_scans", "dnsx_company", subjectPreview("domains")),
	standardScanTable("github_recon_scans", "github_recon", "company_name"),
	standardScanTable("katana_company_scans", "katana_company", subjectPreview("domains")),
	standardScanTable("metabigor_company_scans", "metabigor_company", "company_name"),
	standardScanTable("securitytrails_company_scans", "securitytrails_company", "company_name"),
	standardScanTable("shodan_company_scans", "shodan_company", "company_name"),

	// URL workflow discovery.
	standardScanTable("katana_url_scans", "katana_url", "url"),
	standardScanTable("linkfinder_url_scans", "linkfinder_url", "url"),
	standardScanTable("waybackurls_scans", "waybackurls", "url"),
	standardScanTable("gau_url_scans", "gau_url", "url"),
	standardScanTable("gospider_url_scans", "gospider_url", "url"),
	standardScanTable("ffuf_url_scans", "ffuf_url", "url"),

	// URL workflow attack-surface passes.
	standardScanTable("arjun_scans", "arjun", ""),
	standardScanTable("x8_scans", "x8", ""),
	standardScanTable("ffuf_scans", "ffuf", ""),
	standardScanTable("nuclei_scans", "nuclei", subjectPreview("array_to_string(targets, ', ')")),
	standardScanTable("waf_probe_scans", "waf_probe", "url"),

	// The five tables that never had the full column set. They are listed here rather than left out
	// because leaving a scan table out is exactly the defect this list exists to fix.
	{
		table: "ip_port_scans", scanType: "ip_port",
		scanID: "scan_id", status: "status", errText: "error_message",
		command: "command", execTime: "execution_time",
	},
	{
		table: "company_metadata_scans", scanType: "company_metadata",
		scanID: "scan_id", status: "status", errText: "error_message",
		execTime: "execution_time",
	},
	{
		table: "endpoint_validation_scans", scanType: "endpoint_validation",
		scanID: "scan_id", status: "status", result: "result", errText: "error",
		execTime: "execution_time",
	},
	{
		table: "endpoint_investigation_scans", scanType: "endpoint_investigation",
		scanID: "scan_id", status: "status", result: "result", errText: "error",
		execTime: "execution_time",
	},
	{
		table: "vector_scans", scanType: "vector_scan",
		subject: "category || ' / ' || tool", status: "status", errText: "error",
	},
}

// GetAllScansForScopeTarget retrieves all scans for a scope target
func GetAllScansForScopeTarget(w http.ResponseWriter, r *http.Request) {
	scopeTargetID := mux.Vars(r)["id"]
	if scopeTargetID == "" {
		http.Error(w, "Scope target ID is required", http.StatusBadRequest)
		return
	}

	// A scope target that does not exist and a scope target that has never been scanned both used to
	// answer with an empty array. Those are different answers and a caller cannot act on either
	// without knowing which one it got, so a missing target is now a 404.
	var exists bool
	if err := dbPool.QueryRow(context.Background(),
		`SELECT EXISTS(SELECT 1 FROM scope_targets WHERE id = $1)`, scopeTargetID).Scan(&exists); err != nil {
		log.Printf("[ERROR] Failed to look up scope target %s: %v", scopeTargetID, err)
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}
	if !exists {
		http.Error(w, "Scope target not found", http.StatusNotFound)
		return
	}

	var allScans = []ScanSummary{}
	for _, source := range allScanTables {
		rows, err := dbPool.Query(context.Background(), source.selectQuery(r.URL.Query().Get("output") == "true"), scopeTargetID)
		if err != nil {
			// One table an older database has not migrated yet must not blank the whole list. The
			// previous code returned 500 on the first failure, which turns a single missing table
			// into "this target has no scans at all".
			log.Printf("[ERROR] Failed to fetch %s scans: %v", source.table, err)
			continue
		}
		for rows.Next() {
			var scan ScanSummary
			if err := rows.Scan(
				&scan.ID,
				&scan.ScanID,
				&scan.Domain,
				&scan.Status,
				&scan.Result,
				&scan.Error,
				&scan.StdOut,
				&scan.StdErr,
				&scan.Command,
				&scan.ExecTime,
				&scan.CreatedAt,
			); err != nil {
				log.Printf("[ERROR] Failed to scan %s row: %v", source.table, err)
				continue
			}
			scan.ScanType = source.scanType
			allScans = append(allScans, scan)
		}
		rows.Close()
	}

	// Sort all scans by creation date, newest first
	sort.Slice(allScans, func(i, j int) bool {
		return allScans[i].CreatedAt.After(allScans[j].CreatedAt)
	})

	w.WriteHeader(http.StatusOK)
	json.NewEncoder(w).Encode(allScans)
}
