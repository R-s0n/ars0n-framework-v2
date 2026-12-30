package utils

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/gorilla/mux"
	"github.com/jackc/pgx/v5"
)

const maxChildrenBatchSize = 500

func isAllowedChildPair(parentType, childType string) bool {
	p := strings.ToLower(strings.TrimSpace(parentType))
	c := strings.ToLower(strings.TrimSpace(childType))
	switch p {
	case "company":
		return c == "wildcard" || c == "url"
	case "wildcard":
		return c == "url"
	default:
		return false
	}
}

func canonicalChildType(raw string) (string, bool) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "wildcard":
		return "Wildcard", true
	case "url":
		return "URL", true
	default:
		return "", false
	}
}

// normalizeChildValue returns the target value for something a parent found, or false when no target
// can be made of it. A wildcard may come as a whole address: only its host counts.
func normalizeChildValue(childType, raw string) (string, bool) {
	switch childType {
	case "Wildcard":
		domain, err := NormalizeCompanyDomain(strings.TrimPrefix(strings.TrimSpace(raw), "*."))
		if err != nil {
			return "", false
		}
		return "*." + domain, true
	case "URL":
		value, err := NormalizeScopeTargetValue("URL", raw)
		return value, err == nil
	default:
		return "", false
	}
}

func hostFromURL(raw string) string {
	parsed, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return ""
	}
	return strings.ToLower(parsed.Hostname())
}

func hostMatchesWildcard(host, wildcardScope string) bool {
	if host == "" {
		return false
	}
	base := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(wildcardScope), "*."))
	if base == "" {
		return false
	}
	return host == base || strings.HasSuffix(host, "."+base)
}

// withHost is the address with another host and the same port.
func withHost(address, host string) string {
	u, err := url.Parse(address)
	if err != nil {
		return address
	}
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	if port := u.Port(); port != "" {
		host += ":" + port
	}
	u.Host = host
	return u.String()
}

// normalizeURLMatchKey is the form two addresses share when they are the same site. httpx writes the
// default port out and people leave it off. A path keeps its case, because servers tell them apart.
func normalizeURLMatchKey(raw string) string {
	raw = strings.TrimSpace(raw)
	if !strings.Contains(raw, "://") {
		raw = "https://" + raw
	}
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Host == "" {
		return strings.TrimRight(strings.ToLower(raw), "/")
	}
	parsed.Scheme = strings.ToLower(parsed.Scheme)
	parsed.Host = withoutDefaultPort(parsed.Scheme, strings.ToLower(parsed.Host))
	return strings.TrimRight(parsed.String(), "/")
}

func isLiveScanStatus(status string) bool {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case "pending", "queued", "starting", "running", "processing", "cancelling", "awaiting_input", "paused":
		return true
	default:
		return false
	}
}

type scopeTargetChildItem struct {
	Name         string         `json:"name"`
	ItemKey      string         `json:"item_key,omitempty"`
	TargetID     *string        `json:"target_id"`
	Linked       bool           `json:"linked"`
	LinkedTo     string         `json:"linked_to,omitempty"` // the other parent it belongs to
	WorkflowID   *string        `json:"workflow_id,omitempty"`
	Status       string         `json:"status"`
	CurrentStep  string         `json:"current_step"`
	Counts       map[string]int `json:"counts"`
	Primary      *int           `json:"primary_count,omitempty"`
	Percent      int            `json:"percent"`
	LessonsDone  int            `json:"lessons_done"`
	LessonsTotal int            `json:"lessons_total"`
	NextLesson   *NextLessonRef `json:"next_lesson,omitempty"`
	LeftOut      bool           `json:"left_out"`
	Tag          string         `json:"tag,omitempty"`
	Gone         bool           `json:"gone,omitempty"`
	FirstFound   *time.Time     `json:"first_found,omitempty"`
	LastFound    *time.Time     `json:"last_found,omitempty"`
	RemovedAt    *time.Time     `json:"removed_at,omitempty"`
	GoneSince    *time.Time     `json:"gone_since,omitempty"`
	// Server is what the scans of the parent found out about a found server. Only for URL targets.
	Server *foundServerInfo `json:"server,omitempty"`
}

type existingChildRow struct {
	ID          string
	Type        string
	ScopeTarget string
	ParentID    string
	ParentName  string
	WorkflowID  string
	AskFor      string
}

// collectParentCandidates extracts candidate child target values from the parent's discovered data.
func collectParentCandidates(ctx context.Context, parentID, parentType, childType string) ([]string, error) {
	seen := map[string]bool{}
	out := make([]string, 0)
	add := func(v string) {
		norm, ok := normalizeChildValue(childType, v)
		if !ok {
			return
		}
		key := strings.ToLower(norm)
		if childType == "URL" {
			key = normalizeURLMatchKey(norm)
		}
		if seen[key] {
			return
		}
		seen[key] = true
		out = append(out, norm)
	}

	switch {
	case strings.EqualFold(parentType, "Company") && childType == "Wildcard":
		rows, err := dbPool.Query(ctx, `SELECT domain FROM consolidated_company_domains WHERE scope_target_id = $1 ORDER BY domain ASC`, parentID)
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		for rows.Next() {
			var d string
			if rows.Scan(&d) == nil {
				add(d)
			}
		}

	case strings.EqualFold(parentType, "Company") && childType == "URL":
		rows, err := dbPool.Query(ctx, `
			SELECT DISTINCT lws.url
			  FROM live_web_servers lws
			  JOIN ip_port_scans ips ON lws.scan_id = ips.scan_id
			 WHERE ips.scope_target_id = $1 AND `+LatestIPPortScanFilter("ips")+` AND lws.url IS NOT NULL AND lws.url <> ''
			 ORDER BY lws.url ASC`, parentID)
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		for rows.Next() {
			var u string
			if rows.Scan(&u) == nil {
				add(u)
			}
		}

	case strings.EqualFold(parentType, "Wildcard") && childType == "URL":
		// Pull URLs from the latest finished httpx scan first, then any promoted target_urls that still
		// answer.
		if live, err := LatestLiveWebServers(ctx, parentID); err == nil {
			for _, address := range live {
				add(address)
			}
		}
		if rows, qerr := dbPool.Query(ctx, `SELECT DISTINCT url FROM target_urls WHERE scope_target_id = $1 AND url IS NOT NULL AND url <> '' AND NOT COALESCE(no_longer_live, false) ORDER BY url ASC`, parentID); qerr == nil {
			defer rows.Close()
			for rows.Next() {
				var u string
				if rows.Scan(&u) == nil {
					add(u)
				}
			}
		}
	}

	sort.Strings(out)
	return out, nil
}

// collectChildMetricsAndStatus runs grouped queries for only the supplied child target IDs.
func collectChildMetricsAndStatus(ctx context.Context, childType string, targetIDs []string) (map[string]map[string]int, map[string]bool, map[string]bool) {
	counts := map[string]map[string]int{}
	running := map[string]bool{}
	finished := map[string]bool{}
	if len(targetIDs) == 0 {
		return counts, running, finished
	}

	addCount := func(id, key string, n int) {
		if counts[id] == nil {
			counts[id] = map[string]int{}
		}
		counts[id][key] = n
	}

	runGrouped := func(key, query string) {
		rows, err := dbPool.Query(ctx, query, targetIDs)
		if err != nil {
			log.Printf("[CHILDREN] grouped count %s: %v", key, err)
			return
		}
		defer rows.Close()
		for rows.Next() {
			var id string
			var n int
			if rows.Scan(&id, &n) == nil {
				addCount(id, key, n)
			}
		}
	}

	if childType == "Wildcard" {
		runGrouped("subdomains",
			`SELECT scope_target_id::text, count(*)::int FROM consolidated_subdomains WHERE scope_target_id = ANY($1::uuid[]) GROUP BY 1`)
		runGrouped("live_servers",
			`SELECT scope_target_id::text, count(*)::int FROM target_urls WHERE scope_target_id = ANY($1::uuid[]) AND NOT COALESCE(no_longer_live, false) GROUP BY 1`)

		if rows, err := dbPool.Query(ctx, `
			SELECT DISTINCT ON (scope_target_id) scope_target_id::text, result,
			       bool_or(status = 'success') OVER (PARTITION BY scope_target_id)
			  FROM nuclei_scans
			 WHERE scope_target_id = ANY($1::uuid[])
			   AND (status = 'success' OR (status = 'cancelled' AND COALESCE(result, '') <> ''))
			 ORDER BY scope_target_id, created_at DESC`, targetIDs); err != nil {
			log.Printf("[CHILDREN] latest nuclei scans: %v", err)
		} else {
			defer rows.Close()
			for rows.Next() {
				var id string
				var res sql.NullString
				var completed bool
				if rows.Scan(&id, &res, &completed) == nil {
					// A cancelled scan keeps the findings it saved, but it did not finish.
					finished[id] = completed
					if res.Valid && res.String != "" {
						total, impactful := nucleiSeverityCounts(res.String)
						addCount(id, "findings", total)
						addCount(id, "impactful", impactful)
					} else {
						addCount(id, "findings", 0)
					}
				}
			}
		}

		// Latest auto_scan_sessions determines both running and finished state for Wildcards.
		if rows, err := dbPool.Query(ctx, `
			SELECT DISTINCT ON (scope_target_id) scope_target_id::text, COALESCE(status, '')
			  FROM auto_scan_sessions
			 WHERE scope_target_id = ANY($1::uuid[])
			 ORDER BY scope_target_id, started_at DESC`, targetIDs); err != nil {
			log.Printf("[CHILDREN] latest auto scans: %v", err)
		} else {
			defer rows.Close()
			for rows.Next() {
				var id, st string
				if rows.Scan(&id, &st) == nil {
					if isLiveScanStatus(st) {
						running[id] = true
					} else if strings.EqualFold(st, "completed") {
						finished[id] = true
					}
				}
			}
		}
	} else if childType == "URL" {
		runGrouped("endpoints",
			`SELECT scope_target_id::text, count(*)::int FROM consolidated_url_endpoints WHERE scope_target_id = ANY($1::uuid[]) AND deleted_at IS NULL GROUP BY 1`)
		runGrouped("parameters",
			`SELECT scope_target_id::text, count(*)::int FROM parameter_enumeration_results WHERE scope_target_id = ANY($1::uuid[]) GROUP BY 1`)
		runGrouped("attack_vectors",
			`SELECT scope_target_id::text, count(*)::int FROM attack_vectors WHERE scope_target_id = ANY($1::uuid[]) AND deleted_at IS NULL GROUP BY 1`)
		runGrouped("findings", `
			SELECT scope_target_id::text, sum(finding_count)::int
			  FROM (
				SELECT DISTINCT ON (scope_target_id, tool)
					scope_target_id,
					COALESCE(finding_count, 0) AS finding_count
				  FROM vector_scans
				 WHERE scope_target_id = ANY($1::uuid[]) AND status = 'completed'
				 ORDER BY scope_target_id, tool, created_at DESC
			  ) t
			 GROUP BY 1`)
	}

	return counts, running, finished
}

func sectionSlugFromRunKind(kindKey, targetType string) string {
	sk, ok := ScanKindByKey(kindKey)
	if !ok {
		return ""
	}
	sec := sk.Section
	if sk.SectionFor != nil {
		sec = sk.SectionFor(ActivityRow{Kind: kindKey, ScopeTargetType: targetType})
	}
	if idx := strings.IndexByte(sec, '/'); idx >= 0 {
		return sec[idx+1:]
	}
	return sec
}

// HandleGetScopeTargetChildren answers GET /scopetarget/{id}/children?type=Wildcard|URL.
func HandleGetScopeTargetChildren(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	parentID := strings.TrimSpace(mux.Vars(r)["id"])
	if _, err := uuid.Parse(parentID); err != nil {
		http.Error(w, "Invalid scope target ID", http.StatusBadRequest)
		return
	}
	childType, ok := canonicalChildType(r.URL.Query().Get("type"))
	if !ok {
		http.Error(w, "Query parameter type must be Wildcard or URL", http.StatusBadRequest)
		return
	}

	var parentType, parentName string
	err := dbPool.QueryRow(ctx, `SELECT type, scope_target FROM scope_targets WHERE id = $1`, parentID).Scan(&parentType, &parentName)
	if errors.Is(err, pgx.ErrNoRows) {
		http.Error(w, "Scope target not found", http.StatusNotFound)
		return
	}
	if err != nil {
		log.Printf("[CHILDREN] lookup parent %s: %v", parentID, err)
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}
	if !isAllowedChildPair(parentType, childType) {
		http.Error(w, "That child workflow type is not allowed for this target", http.StatusBadRequest)
		return
	}

	allowedIDs, err := AccessibleScopeTargetIDSet(ctx, AuthUserFromContext(ctx))
	if err != nil {
		WriteError(w, http.StatusInternalServerError, "db_error", "Failed checking target visibility")
		return
	}

	candidates, err := collectParentCandidates(ctx, parentID, parentType, childType)
	if err != nil {
		log.Printf("[CHILDREN] collect candidates for %s: %v", parentID, err)
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}

	// A server that was found by address is tested by its name when it has one, and stays one row.
	servers, foundAt := map[string]*foundServerInfo{}, map[string]string{}
	if childType == "URL" {
		if servers, err = loadFoundServers(ctx, parentID); err != nil {
			log.Printf("[CHILDREN] what is known about the servers of %s: %v", parentID, err)
			http.Error(w, "Internal Server Error", http.StatusInternalServerError)
			return
		}
		for key, server := range servers {
			if tested := normalizeURLMatchKey(server.TestURL); tested != key {
				foundAt[tested] = key
			}
		}
	}

	// Load accessible targets of childType.
	rows, err := dbPool.Query(ctx, `
		SELECT st.id::text, st.type, st.scope_target, COALESCE(st.parent_id::text, ''), COALESCE(p.scope_target, ''),
		       COALESCE(st.workflow_id::text, ''), st.ask_for_host
		  FROM scope_targets st
		  LEFT JOIN scope_targets p ON p.id = st.parent_id
		 WHERE st.type = $1
		 ORDER BY st.created_at ASC`, childType)
	if err != nil {
		log.Printf("[CHILDREN] list targets of type %s: %v", childType, err)
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}
	defer rows.Close()

	matchKey := func(val string) string {
		if childType == "URL" {
			key := normalizeURLMatchKey(val)
			if found, ok := foundAt[key]; ok {
				return found
			}
			return key
		}
		norm, ok := normalizeChildValue(childType, val)
		if ok {
			return strings.ToLower(norm)
		}
		return strings.ToLower(strings.TrimSpace(val))
	}

	var accessible []existingChildRow
	restrictedKeys := map[string]bool{}
	for rows.Next() {
		var row existingChildRow
		if rows.Scan(&row.ID, &row.Type, &row.ScopeTarget, &row.ParentID, &row.ParentName, &row.WorkflowID, &row.AskFor) != nil {
			continue
		}
		if allowedIDs != nil && !allowedIDs[row.ID] {
			restrictedKeys[matchKey(row.ScopeTarget)] = true
			continue
		}
		if allowedIDs != nil && !allowedIDs[row.ParentID] {
			row.ParentName = ""
		}
		accessible = append(accessible, row)
	}

	candidateKeys := map[string]bool{}
	filteredCandidates := make([]string, 0, len(candidates))
	for _, c := range candidates {
		ck := matchKey(c)
		if restrictedKeys[ck] {
			continue
		}
		candidateKeys[ck] = true
		filteredCandidates = append(filteredCandidates, c)
	}
	candidates = filteredCandidates

	matchedByKey := map[string]existingChildRow{}
	linkedTargets := make([]existingChildRow, 0)
	var elsewhere []existingChildRow
	for _, t := range accessible {
		k := matchKey(t.ScopeTarget)
		if t.ParentID == parentID {
			linkedTargets = append(linkedTargets, t)
			matchedByKey[k] = t
			continue
		}
		if t.ParentID != "" {
			elsewhere = append(elsewhere, t)
			continue
		}
		// Unlinked target matching by name so existing installs work immediately.
		matched := false
		if strings.EqualFold(parentType, "Company") && childType == "Wildcard" {
			matched = candidateKeys[k]
		} else if strings.EqualFold(parentType, "Wildcard") && childType == "URL" {
			matched = candidateKeys[k] || hostMatchesWildcard(hostFromURL(t.ScopeTarget), parentName)
		} else if strings.EqualFold(parentType, "Company") && childType == "URL" {
			matched = candidateKeys[k]
		}
		if matched {
			if _, exists := matchedByKey[k]; !exists {
				matchedByKey[k] = t
			}
		}
	}

	// Two parents can share a child, and a target has one parent. Where the other parent holds it, the
	// row still has to open it: offering to add it again would change nothing.
	for _, t := range elsewhere {
		k := matchKey(t.ScopeTarget)
		if _, exists := matchedByKey[k]; !exists && candidateKeys[k] {
			matchedByKey[k] = t
		}
	}

	// Build unified target list (explicitly linked + name-matched) and collect their IDs.
	includedTargetByID := map[string]existingChildRow{}
	for _, t := range linkedTargets {
		includedTargetByID[t.ID] = t
	}
	for _, t := range matchedByKey {
		includedTargetByID[t.ID] = t
	}

	targetIDs := make([]string, 0, len(includedTargetByID))
	targetIDSet := map[string]bool{}
	for id := range includedTargetByID {
		targetIDs = append(targetIDs, id)
		targetIDSet[id] = true
	}

	countsByID, runningByID, finishedByID := collectChildMetricsAndStatus(ctx, childType, targetIDs)
	latestRuns := QueryLatestRunsByTarget(ctx, targetIDSet)

	buildAddedItem := func(t existingChildRow) scopeTargetChildItem {
		idCopy := t.ID
		var wfPtr *string
		if t.WorkflowID != "" {
			w := t.WorkflowID
			wfPtr = &w
		}
		c := countsByID[t.ID]
		if c == nil {
			c = map[string]int{}
		}

		latest, hasLatest := latestRuns[t.ID]
		isRunning := runningByID[t.ID] || (hasLatest && isLiveScanStatus(latest.Status))
		isFinished := childType == "Wildcard" && finishedByID[t.ID]

		status := "not_started"
		if isRunning {
			status = "running"
		} else if isFinished {
			status = "finished"
		} else if hasLatest || len(c) > 0 {
			status = "in_progress"
		}

		currentStep := ""
		if hasLatest {
			currentStep = sectionSlugFromRunKind(latest.Kind, childType)
		}

		var primary *int
		if childType == "Wildcard" {
			if v, ok := c["subdomains"]; ok {
				vv := v
				primary = &vv
			}
		} else if childType == "URL" {
			if v, ok := c["endpoints"]; ok {
				vv := v
				primary = &vv
			}
		}

		linkedTo := ""
		if t.ParentID != parentID {
			linkedTo = t.ParentName
		}
		server := servers[matchKey(t.ScopeTarget)]
		if server != nil && normalizeURLMatchKey(t.ScopeTarget) != normalizeURLMatchKey(server.TestURL) {
			// The tests of a target go to the address it was made with.
			own := *server
			own.TestURL, own.AskFor = t.ScopeTarget, t.AskFor
			server = &own
		}

		return scopeTargetChildItem{
			Name:        t.ScopeTarget,
			TargetID:    &idCopy,
			Linked:      t.ParentID == parentID,
			LinkedTo:    linkedTo,
			WorkflowID:  wfPtr,
			Status:      status,
			CurrentStep: currentStep,
			Counts:      c,
			Primary:     primary,
			Server:      server,
		}
	}

	items := make([]scopeTargetChildItem, 0, len(includedTargetByID)+len(candidates))
	emittedKeys := map[string]bool{}

	for _, t := range includedTargetByID {
		items = append(items, buildAddedItem(t))
		emittedKeys[matchKey(t.ScopeTarget)] = true
	}
	for _, cand := range candidates {
		k := matchKey(cand)
		if emittedKeys[k] {
			continue
		}
		emittedKeys[k] = true
		items = append(items, scopeTargetChildItem{
			Name:        cand,
			ItemKey:     k,
			TargetID:    nil,
			Linked:      false,
			Status:      "not_added",
			CurrentStep: "",
			Counts:      map[string]int{},
			Server:      servers[k],
		})
	}

	// Merge server-computed progress and asset history summaries onto every child row.
	if progSummaries, perr := ComputeChildProgressSummaries(ctx, parentID, parentType, childType, items, AuthUserFromContext(ctx)); perr == nil {
		for idx := range items {
			mk := matchKey(items[idx].Name)
			items[idx].ItemKey = mk
			if s, ok := progSummaries[items[idx].Name]; ok {
				items[idx].Percent = s.Percent
				items[idx].LessonsDone = s.LessonsDone
				items[idx].LessonsTotal = s.LessonsTotal
				items[idx].NextLesson = s.NextLesson
				items[idx].LeftOut = s.LeftOut
				items[idx].Tag = s.Tag
				items[idx].Gone = s.Gone
				items[idx].FirstFound = s.FirstFound
				items[idx].LastFound = s.LastFound
				items[idx].RemovedAt = s.RemovedAt
				items[idx].GoneSince = s.GoneSince
				if s.LessonsTotal > 0 && s.LessonsDone == s.LessonsTotal && items[idx].Status != "running" {
					items[idx].Status = "finished"
				}
			}
		}
	} else {
		log.Printf("[CHILDREN] compute child progress summaries for %s: %v", parentID, perr)
	}

	// Include gone history items that were never added as a child target (excluding restricted keys
	// and manually removed items) so the Gone group in NestedWorkflowStepBody / ServerPicker shows them too.
	if histBatch, herr := LoadAssetProgressBatch(ctx, []string{parentID}); herr == nil {
		histKind := childHistoryKindForType(childType)
		if ld := histBatch.ByTargetKind[parentID+"|"+histKind]; ld != nil {
			for _, hs := range ld.Items {
				if hs == nil || !hs.Gone || hs.Removed {
					continue
				}
				dispName := hs.Label
				if childType == "Wildcard" {
					if norm, ok := normalizeChildValue("Wildcard", dispName); ok {
						dispName = norm
					}
				}
				mk := matchKey(dispName)
				if mk == "" || emittedKeys[mk] || restrictedKeys[mk] {
					continue
				}
				emittedKeys[mk] = true
				items = append(items, scopeTargetChildItem{
					Name:         dispName,
					ItemKey:      mk,
					TargetID:     nil,
					Linked:       false,
					Status:       "not_added",
					Counts:       map[string]int{},
					Tag:          "gone",
					Gone:         true,
					FirstFound:   hs.FirstFound,
					LastFound:    hs.LastFound,
					GoneSince:    hs.GoneSince,
					Server:       servers[mk],
				})
			}
		}
	}

	tagRank := func(it scopeTargetChildItem) int {
		if it.Gone {
			return 3
		}
		if it.Tag == "new" {
			return 0
		}
		if it.Tag == "back" {
			return 1
		}
		return 2
	}
	statusRank := map[string]int{
		"running":     0,
		"finished":    1,
		"in_progress": 2,
		"not_started": 3,
		"not_added":   4,
	}
	sort.Slice(items, func(i, j int) bool {
		ti, tj := tagRank(items[i]), tagRank(items[j])
		if ti != tj {
			return ti < tj
		}
		ri, rj := statusRank[items[i].Status], statusRank[items[j].Status]
		if ri != rj {
			return ri < rj
		}
		return strings.ToLower(items[i].Name) < strings.ToLower(items[j].Name)
	})

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(map[string]interface{}{
		"parent_id":   parentID,
		"parent_type": parentType,
		"child_type":  childType,
		"items":       items,
	})
}

type createChildrenRequest struct {
	Type       string   `json:"type"`
	Values     []string `json:"values"`
	WorkflowID string   `json:"workflow_id,omitempty"`
}

type childCreateResult struct {
	ID          string  `json:"id"`
	Type        string  `json:"type"`
	ScopeTarget string  `json:"scope_target"`
	ParentID    *string `json:"parent_id,omitempty"`
	Visibility  string  `json:"visibility"`
	WorkflowID  *string `json:"workflow_id,omitempty"`
	Created     bool    `json:"created"`
}

// wouldCreateTargetCycle returns true if setting childID.parent_id = parentID would create a cycle.
func wouldCreateTargetCycle(ctx context.Context, tx pgx.Tx, childID, parentID string) bool {
	if childID == parentID {
		return true
	}
	curr := parentID
	for depth := 0; depth < 8 && curr != ""; depth++ {
		var nextParent sql.NullString
		if err := tx.QueryRow(ctx, `SELECT parent_id::text FROM scope_targets WHERE id = $1`, curr).Scan(&nextParent); err != nil {
			return false
		}
		if !nextParent.Valid || nextParent.String == "" {
			return false
		}
		if nextParent.String == childID {
			return true
		}
		curr = nextParent.String
	}
	return false
}

// HandleCreateScopeTargetChildren handles POST /scopetarget/{id}/children.
// Adds up to 500 child targets in one transaction, reusing accessible existing targets of the same
// type and name, and copying the parent's visibility and member ACLs onto newly created children.
func HandleCreateScopeTargetChildren(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	parentID := strings.TrimSpace(mux.Vars(r)["id"])
	if _, err := uuid.Parse(parentID); err != nil {
		http.Error(w, "Invalid scope target ID", http.StatusBadRequest)
		return
	}

	var req createChildrenRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "Invalid request body", http.StatusBadRequest)
		return
	}
	childType, ok := canonicalChildType(req.Type)
	if !ok {
		http.Error(w, "type must be Wildcard or URL", http.StatusBadRequest)
		return
	}
	if len(req.Values) == 0 {
		http.Error(w, "values must contain at least one target", http.StatusBadRequest)
		return
	}

	// A found server is added under the address it is tested at, and keeps the other ones it has.
	known := map[string]targetAddresses{}
	if childType == "URL" {
		servers, err := loadServerIdentities(ctx, []string{parentID}, false)
		if err != nil {
			WriteError(w, http.StatusInternalServerError, "db_error", "Failed reading what is known about these servers")
			return
		}
		byName := keysByName(servers[parentID])
		for i, value := range req.Values {
			key := normalizeURLMatchKey(value)
			if found, ok := byName[key]; ok {
				key = found
			}
			if server, ok := servers[parentID][key]; ok {
				req.Values[i], _ = server.id.testAddress(server.address)
				known[normalizeURLMatchKey(req.Values[i])] = targetAddressesOf(server.address, req.Values[i], server.id)
				// The list may still have a target that was made with the bare address.
				known[key] = targetAddressesOf(server.address, server.address, server.id)
			}
		}
	}
	if len(req.Values) > maxChildrenBatchSize {
		http.Error(w, "At most 500 child targets can be added at once", http.StatusBadRequest)
		return
	}

	// Normalize and deduplicate incoming values while preserving order.
	values := make([]string, 0, len(req.Values))
	seen := map[string]bool{}
	for _, raw := range req.Values {
		norm, valid := normalizeChildValue(childType, raw)
		if !valid {
			http.Error(w, "Invalid "+childType+" target value: "+raw, http.StatusBadRequest)
			return
		}
		k := strings.ToLower(norm)
		if childType == "URL" {
			k = normalizeURLMatchKey(norm)
		}
		if seen[k] {
			continue
		}
		seen[k] = true
		values = append(values, norm)
	}

	user := AuthUserFromContext(ctx)
	allowedIDs, err := AccessibleScopeTargetIDSet(ctx, user)
	if err != nil {
		WriteError(w, http.StatusInternalServerError, "db_error", "Failed checking target visibility")
		return
	}

	tx, err := dbPool.Begin(ctx)
	if err != nil {
		http.Error(w, "Failed to start transaction", http.StatusInternalServerError)
		return
	}
	defer tx.Rollback(ctx)

	var parentType, parentVisibility string
	var parentCreatedBy sql.NullString
	err = tx.QueryRow(ctx, `
		SELECT type, COALESCE(visibility, 'workspace'), created_by::text
		  FROM scope_targets
		 WHERE id = $1`, parentID).Scan(&parentType, &parentVisibility, &parentCreatedBy)
	if errors.Is(err, pgx.ErrNoRows) {
		http.Error(w, "Parent scope target not found", http.StatusNotFound)
		return
	}
	if err != nil {
		log.Printf("[CHILDREN] lookup parent %s: %v", parentID, err)
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}
	if !isAllowedChildPair(parentType, childType) {
		http.Error(w, "That child workflow type is not allowed for this parent target", http.StatusBadRequest)
		return
	}

	// Validate optional workflow_id against custom_workflows.
	var workflowIDStr string
	if wfID := strings.TrimSpace(req.WorkflowID); wfID != "" {
		var wfBase string
		err := tx.QueryRow(ctx, `SELECT base FROM custom_workflows WHERE id = $1`, wfID).Scan(&wfBase)
		switch {
		case errors.Is(err, pgx.ErrNoRows):
			// The parent's step can still name a workflow that has been deleted. The step shows the
			// default one then, so that is what the child gets.
			log.Printf("[CHILDREN] workflow %s no longer exists; children of %s get the default", wfID, parentID)
		case err != nil:
			http.Error(w, "Selected workflow was not found", http.StatusBadRequest)
			return
		case !strings.EqualFold(wfBase, childType):
			http.Error(w, "Selected workflow does not match child type", http.StatusBadRequest)
			return
		default:
			if gCode, gMsg := ValidateChildWorkflowDepthTx(ctx, tx, parentID, wfID); gCode != 0 {
				http.Error(w, gMsg, gCode)
				return
			}
			workflowIDStr = wfID
		}
	}

	// Load existing targets of childType so we can reuse any accessible match without duplicating.
	existingByKey := map[string]existingChildRow{}
	if eRows, eerr := tx.Query(ctx, `
		SELECT id::text, type, scope_target, COALESCE(parent_id::text, ''), COALESCE(workflow_id::text, '')
		  FROM scope_targets
		 WHERE type = $1
		 ORDER BY created_at ASC`, childType); eerr == nil {
		for eRows.Next() {
			var row existingChildRow
			if eRows.Scan(&row.ID, &row.Type, &row.ScopeTarget, &row.ParentID, &row.WorkflowID) != nil {
				continue
			}
			if allowedIDs != nil && !allowedIDs[row.ID] {
				continue
			}
			k := strings.ToLower(row.ScopeTarget)
			if childType == "URL" {
				k = normalizeURLMatchKey(row.ScopeTarget)
			} else if norm, ok := normalizeChildValue(childType, row.ScopeTarget); ok {
				k = strings.ToLower(norm)
			}
			if _, exists := existingByKey[k]; !exists {
				existingByKey[k] = row
			}
		}
		eRows.Close()
	}

	callerID := parentCreatedBy.String
	if user != nil && user.ID != "" {
		callerID = user.ID
	}

	results := make([]childCreateResult, 0, len(values))
	createdIDs := make([]string, 0)
	reusedIDs := make([]string, 0)

	for _, val := range values {
		k := strings.ToLower(val)
		if childType == "URL" {
			k = normalizeURLMatchKey(val)
		}

		addresses := known[k]
		existing, found := existingByKey[k]
		for _, other := range addresses.OtherHosts {
			if !found {
				existing, found = existingByKey[normalizeURLMatchKey(withHost(val, other))]
			}
		}
		if found {
			linkedParent := existing.ParentID
			if linkedParent == "" && !wouldCreateTargetCycle(ctx, tx, existing.ID, parentID) {
				if _, uerr := tx.Exec(ctx, `UPDATE scope_targets SET parent_id = $1 WHERE id = $2 AND parent_id IS NULL`, parentID, existing.ID); uerr != nil {
					log.Printf("[CHILDREN] link existing %s to %s: %v", existing.ID, parentID, uerr)
					http.Error(w, "Failed to link existing scope target", http.StatusInternalServerError)
					return
				}
				linkedParent = parentID
			}
			var vis string
			_ = tx.QueryRow(ctx, `SELECT COALESCE(visibility, 'workspace') FROM scope_targets WHERE id = $1`, existing.ID).Scan(&vis)
			var pPtr, wPtr *string
			if linkedParent != "" {
				p := linkedParent
				pPtr = &p
			}
			if existing.WorkflowID != "" {
				w := existing.WorkflowID
				wPtr = &w
			}
			reusedIDs = append(reusedIDs, existing.ID)
			results = append(results, childCreateResult{
				ID:          existing.ID,
				Type:        existing.Type,
				ScopeTarget: existing.ScopeTarget,
				ParentID:    pPtr,
				Visibility:  vis,
				WorkflowID:  wPtr,
				Created:     false,
			})
			continue
		}

		// The parent's members get the same access, so a restricted parent has restricted children.
		newID, err := newScopeTarget{
			Type:       childType,
			Mode:       "Passive",
			Value:      val,
			Visibility: parentVisibility,
			CreatedBy:  callerID,
			ParentID:   parentID,
			WorkflowID: workflowIDStr,
			AccessFrom: parentID,
			Addresses:  addresses,
		}.insert(ctx, tx)
		if err != nil {
			log.Printf("[CHILDREN] insert child %s for parent %s: %v", val, parentID, err)
			http.Error(w, "Failed to create child scope target", http.StatusInternalServerError)
			return
		}

		pCopy := parentID
		var wPtr *string
		if workflowIDStr != "" {
			wCopy := workflowIDStr
			wPtr = &wCopy
		}
		createdIDs = append(createdIDs, newID)
		existingByKey[k] = existingChildRow{
			ID:          newID,
			Type:        childType,
			ScopeTarget: val,
			ParentID:    parentID,
			WorkflowID:  workflowIDStr,
		}
		results = append(results, childCreateResult{
			ID:          newID,
			Type:        childType,
			ScopeTarget: val,
			ParentID:    &pCopy,
			Visibility:  parentVisibility,
			WorkflowID:  wPtr,
			Created:     true,
		})
	}

	if err := tx.Commit(ctx); err != nil {
		log.Printf("[CHILDREN] commit transaction for parent %s: %v", parentID, err)
		http.Error(w, "Failed to save child targets", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(map[string]interface{}{
		"created": createdIDs,
		"reused":  reusedIDs,
		"items":   results,
	})
}
