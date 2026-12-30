package utils

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"math"
	"net/http"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/gorilla/mux"
	"github.com/jackc/pgx/v5"
)

type CategoryProgress struct {
	Key     string `json:"key"`
	Percent int    `json:"percent"`
}

type lessonCatContribution struct {
	raw      float64
	allDone  bool
	noneDone bool
}

// TargetProgress is the authoritative progress payload returned by GET /scopetarget/{id}/progress.
// Only the server computes these numbers so the sidebar, overview, lesson page, target chip,
// and nested workflow tables never disagree.
type TargetProgress struct {
	TargetID          string              `json:"target_id"`
	Type              string              `json:"type"`
	WorkflowID        *string             `json:"workflow_id"`
	Percent           int                 `json:"percent"`
	PercentWithoutNew *int                `json:"percent_without_new,omitempty"`
	Changes           *TargetAssetChanges `json:"changes,omitempty"`
	Categories        []CategoryProgress  `json:"categories,omitempty"`
	LessonsDone       int                 `json:"lessons_done"`
	LessonsTotal      int                 `json:"lessons_total"`
	NextLesson        *NextLessonRef      `json:"next_lesson,omitempty"`
	Lessons           []LessonProgress    `json:"lessons"`
	rawPercent        float64
	allDone           bool
	noneDone          bool
	catRaw            map[string]float64
	catAllDone        map[string]bool
	catNoneDone       map[string]bool
	catCount          map[string]int
}

type NextLessonRef struct {
	Path  string `json:"path"`
	Title string `json:"title"`
}

type LessonProgress struct {
	Path                 string          `json:"path"`
	Title                string          `json:"title,omitempty"`
	Category             string          `json:"category,omitempty"`
	Also                 []string        `json:"also,omitempty"`
	State                string          `json:"state"` // "open" | "done" | "skipped" | "nothing"
	Percent              int             `json:"percent"`
	StepsDone            int             `json:"steps_done"`
	StepsTotal           int             `json:"steps_total"`
	Steps                []StepProgress  `json:"steps,omitempty"`
	Nested               *NestedProgress `json:"nested,omitempty"`
	Locked               bool            `json:"locked,omitempty"`
	rawPercent           float64
	hasWithoutNew        bool
	rawPercentWithoutNew float64
	doneWithoutNew       bool
	countedWithoutNew    bool
	catContrib           map[string]lessonCatContribution
}

type StepProgress struct {
	Key       string     `json:"key"`
	Type      string     `json:"type"`  // "scan" | "auto" | "hand"
	State     string     `json:"state"` // "todo" | "done" | "skipped" | "nothing"
	At        *time.Time `json:"at,omitempty"`
	TurnedOff bool       `json:"turned_off,omitempty"`
	Required  bool       `json:"required,omitempty"` // can't be skipped
}

type NestedProgress struct {
	Over        string           `json:"over"` // "targets" | "lessons"
	ChildType   string           `json:"child_type,omitempty"`
	LessonsEach int              `json:"lessons_each,omitempty"`
	Found       int              `json:"found"`
	Finished    int              `json:"finished"`
	LeftOut     int              `json:"left_out"`
	New         int              `json:"new,omitempty"`
	Gone        int              `json:"gone,omitempty"`
	WorkflowID  *string          `json:"workflow_id,omitempty"`
	Percents    []int            `json:"percents,omitempty"`
	Lessons     []LessonProgress `json:"lessons,omitempty"`
}

// ChildProgressSummary holds per-child fields merged into GET /scopetarget/{id}/children.
type ChildProgressSummary struct {
	Percent      int
	LessonsDone  int
	LessonsTotal int
	NextLesson   *NextLessonRef
	LeftOut      bool
	Tag          string
	Gone         bool
	FirstFound   *time.Time
	LastFound    *time.Time
	RemovedAt    *time.Time
	GoneSince    *time.Time
}

// Optional test hook that counts SQL queries issued by progress computation.
var (
	progressQueryHookMu sync.RWMutex
	progressQueryHook   func(label string)
)

// SetProgressQueryHookForTests installs a query counter hook for performance tests.
func SetProgressQueryHookForTests(fn func(label string)) {
	progressQueryHookMu.Lock()
	defer progressQueryHookMu.Unlock()
	progressQueryHook = fn
}

func observeProgressQuery(label string) {
	progressQueryHookMu.RLock()
	fn := progressQueryHook
	progressQueryHookMu.RUnlock()
	if fn != nil {
		fn(label)
	}
}

// RoundProgressPercent enforces BUILD.md rule 11:
// 100 only when everything is done, 0 only when nothing is (99.6 -> 99, 0.2 -> 1).
func RoundProgressPercent(raw float64, allDone, noneDone bool) int {
	if allDone {
		return 100
	}
	if noneDone || raw <= 0 {
		return 0
	}
	p := int(math.Round(raw))
	if p <= 0 {
		return 1
	}
	if p >= 100 {
		return 99
	}
	return p
}

// activityStatusFinished calls activityAPI.go's activityState so progress uses the exact same
// finished-status definition as the Activity panel (completed or partial only).
func activityStatusFinished(kind, rawStatus string, cancelReq bool, stopReason string) bool {
	res := activityState(activityStateInput{
		Kind:            kind,
		RawStatus:       rawStatus,
		CancelRequested: cancelReq,
		StopReason:      stopReason,
	})
	return res.State == "completed" || res.State == "partial"
}

type progressMarkRow struct {
	StepKey   string
	Item      string
	State     string
	UpdatedAt time.Time
}

type targetRowInfo struct {
	ID          string
	Type        string
	ScopeTarget string
	ParentID    string
	WorkflowID  string
}

type scanFinishSummary struct {
	Done             bool
	EarliestFinishAt time.Time
	LatestFinishAt   time.Time
	LatestCreatedAt  time.Time
}

type progressBatchData struct {
	catalog       *ClientCatalog
	sectionsByWf  map[string][]CatalogSection
	sectionByKey  map[string]CatalogSection
	targetsByID   map[string]targetRowInfo
	allAccessible []targetRowInfo
	restrictedKey map[string]map[string]bool // childType -> matchKey -> true (inaccessible targets)
	workflowsByID map[string]CustomWorkflow

	// Per-parent child candidates (normalized keys + display names)
	candidatesByParent map[string][]string // "<parentID>|<childType>" -> normalized values

	// Servers that were found by address and are tested by name: "<parentID>" -> tested key -> found key,
	// and the other way round. Such a target and the found server are one row.
	foundAt  map[string]map[string]string
	testedAt map[string]map[string]string

	// Marks & tool preferences
	marksByTarget     map[string]map[string]progressMarkRow            // targetID -> stepKey (item=="") -> mark
	itemMarksByTarget map[string]map[string]map[string]progressMarkRow // targetID -> stepKey -> item -> mark
	globalTurnedOff   map[string]bool
	turnedOffByTarget map[string]map[string]bool

	// Per-target scan & proof summaries
	scanDone         map[string]map[string]scanFinishSummary // targetID -> kind -> summary
	customToolDone   map[string]map[string]time.Time         // targetID -> stepKey -> latest finished run
	customToolsByID  map[string]CustomToolRecord             // toolID -> tool metadata
	vectorDone       map[string]map[string]time.Time         // targetID -> "<category>|<tool>" -> latest finish
	manualCrawlDone  map[string]time.Time                    // targetID -> latest finished crawl with >=1 req
	replayDone       map[string]time.Time                    // targetID -> latest request sent from the repeater
	builtFlowDone    map[string]time.Time                    // targetID -> latest built flow run that sent a request
	consolidateSubAt map[string]time.Time                    // wildcard targetID -> max created_at in consolidated_subdomains
	dataPresent      map[string]map[string]bool              // targetID -> dataKey -> exists

	// Asset history batch loaded in O(1) grouped queries across all reachable targets.
	assets *assetProgressBatch

	// Lessons that nested workflows may still unfold on the target being computed. Saving refuses a
	// workflow past the limit, but an imported database was not saved through that check.
	unfoldLeft int
}

func newProgressBatchData(cat *ClientCatalog) *progressBatchData {
	d := &progressBatchData{
		catalog:            cat,
		sectionsByWf:       map[string][]CatalogSection{},
		sectionByKey:       map[string]CatalogSection{},
		targetsByID:        map[string]targetRowInfo{},
		restrictedKey:      map[string]map[string]bool{"Wildcard": {}, "URL": {}},
		workflowsByID:      map[string]CustomWorkflow{},
		candidatesByParent: map[string][]string{},
		foundAt:            map[string]map[string]string{},
		testedAt:           map[string]map[string]string{},
		marksByTarget:      map[string]map[string]progressMarkRow{},
		itemMarksByTarget:  map[string]map[string]map[string]progressMarkRow{},
		globalTurnedOff:    map[string]bool{},
		turnedOffByTarget:  map[string]map[string]bool{},
		scanDone:           map[string]map[string]scanFinishSummary{},
		customToolDone:     map[string]map[string]time.Time{},
		customToolsByID:    map[string]CustomToolRecord{},
		vectorDone:         map[string]map[string]time.Time{},
		manualCrawlDone:    map[string]time.Time{},
		replayDone:         map[string]time.Time{},
		builtFlowDone:      map[string]time.Time{},
		consolidateSubAt:   map[string]time.Time{},
		dataPresent:        map[string]map[string]bool{},
	}
	for _, wf := range cat.Workflows {
		k := strings.ToLower(strings.TrimSpace(wf.Workflow))
		d.sectionsByWf[k] = wf.Sections
		for _, sec := range wf.Sections {
			d.sectionByKey[k+"/"+sec.ID] = sec
		}
	}
	return d
}

func (d *progressBatchData) recordScanFinish(targetID, kind string, createdAt, finishedAt time.Time) {
	if d.scanDone[targetID] == nil {
		d.scanDone[targetID] = map[string]scanFinishSummary{}
	}
	s := d.scanDone[targetID][kind]
	s.Done = true
	fin := finishedAt
	if fin.IsZero() {
		fin = createdAt
	}
	if !fin.IsZero() && (s.EarliestFinishAt.IsZero() || fin.Before(s.EarliestFinishAt)) {
		s.EarliestFinishAt = fin
	}
	if !fin.IsZero() && fin.After(s.LatestFinishAt) {
		s.LatestFinishAt = fin
	}
	if !createdAt.IsZero() && createdAt.After(s.LatestCreatedAt) {
		s.LatestCreatedAt = createdAt
	}
	d.scanDone[targetID][kind] = s
}

func (d *progressBatchData) setDataPresent(targetID, key string, val bool) {
	if !val {
		return
	}
	if d.dataPresent[targetID] == nil {
		d.dataPresent[targetID] = map[string]bool{}
	}
	d.dataPresent[targetID][key] = true
}

func (d *progressBatchData) hasData(targetID, key string) bool {
	return d.dataPresent[targetID] != nil && d.dataPresent[targetID][key]
}

func (d *progressBatchData) isToolTurnedOff(targetID, toolKey string) bool {
	if toolKey == "" {
		return false
	}
	if d.globalTurnedOff[toolKey] {
		return true
	}
	return d.turnedOffByTarget[targetID] != nil && d.turnedOffByTarget[targetID][toolKey]
}

func (d *progressBatchData) getMark(targetID, stepKey string) (progressMarkRow, bool) {
	m := d.marksByTarget[targetID]
	if m == nil {
		return progressMarkRow{}, false
	}
	r, ok := m[stepKey]
	return r, ok
}

func (d *progressBatchData) isItemLeftOut(targetID, stepKey, normItem string) bool {
	m := d.itemMarksByTarget[targetID]
	if m == nil || m[stepKey] == nil {
		return false
	}
	r, ok := m[stepKey][normItem]
	return ok && r.State == "skipped"
}

func parseHttpxResultURLs(result string) []string {
	var urls []string
	seen := map[string]bool{}
	for _, line := range strings.Split(result, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		address := line
		var parsed struct {
			URL string `json:"url"`
		}
		if json.Unmarshal([]byte(line), &parsed) == nil && parsed.URL != "" {
			address = parsed.URL
		}
		if address == "" || seen[address] {
			continue
		}
		seen[address] = true
		urls = append(urls, address)
	}
	return urls
}

func (d *progressBatchData) addCandidate(parentID, childType, raw string) {
	norm, ok := normalizeChildValue(childType, raw)
	if !ok {
		return
	}
	k := parentID + "|" + childType
	d.candidatesByParent[k] = append(d.candidatesByParent[k], norm)
}

// itemKey is the key of a child in the list of this parent.
func (d *progressBatchData) itemKey(parentID, childType, value string) string {
	key := NormalizeNestedItemKey(childType, value)
	if found, ok := d.foundAt[parentID][key]; ok && childType == "URL" {
		return found
	}
	return key
}

// loadServerNames reads which found servers of these parents are tested by name.
func (d *progressBatchData) loadServerNames(ctx context.Context, parentIDs []string) error {
	observeProgressQuery("server_names")
	servers, err := loadServerIdentities(ctx, parentIDs, true)
	if err != nil {
		return err
	}
	for parentID, found := range servers {
		d.foundAt[parentID] = keysByName(found)
		d.testedAt[parentID] = map[string]string{}
		for tested, key := range d.foundAt[parentID] {
			d.testedAt[parentID][key] = tested
		}
	}
	return nil
}

type resolvedChildEntry struct {
	Name         string
	ItemKey      string
	TargetID     string // empty when discovered candidate not yet added as a scope_target
	InCandidates bool
}

// resolveChildrenForParent matches linked children and discovered candidates using the exact
// same rules as HandleGetScopeTargetChildren, while keeping inaccessible targets out of both
// the target list and discovered candidates.
func (d *progressBatchData) resolveChildrenForParent(parent targetRowInfo, childType string) []resolvedChildEntry {
	restricted := d.restrictedKey[childType]

	// Deduplicate raw candidates while excluding any restricted target key.
	candKeyToName := map[string]string{}
	var candKeys []string
	for _, norm := range d.candidatesByParent[parent.ID+"|"+childType] {
		mk := d.itemKey(parent.ID, childType, norm)
		if tested := d.testedAt[parent.ID][mk]; mk == "" || restricted[mk] || tested != "" && restricted[tested] {
			continue
		}
		if _, exists := candKeyToName[mk]; !exists {
			candKeyToName[mk] = norm
			candKeys = append(candKeys, mk)
		}
	}

	matchedByKey := map[string]targetRowInfo{}
	var linked []targetRowInfo
	var elsewhere []targetRowInfo
	for _, t := range d.allAccessible {
		if !strings.EqualFold(t.Type, childType) {
			continue
		}
		mk := d.itemKey(parent.ID, childType, t.ScopeTarget)
		if t.ParentID == parent.ID {
			linked = append(linked, t)
			matchedByKey[mk] = t
			continue
		}
		if t.ParentID != "" {
			elsewhere = append(elsewhere, t)
			continue
		}
		matched := false
		if strings.EqualFold(parent.Type, "Company") && childType == "Wildcard" {
			_, matched = candKeyToName[mk]
		} else if strings.EqualFold(parent.Type, "Wildcard") && childType == "URL" {
			_, matched = candKeyToName[mk]
			if !matched {
				matched = hostMatchesWildcard(hostFromURL(t.ScopeTarget), parent.ScopeTarget)
			}
		} else if strings.EqualFold(parent.Type, "Company") && childType == "URL" {
			_, matched = candKeyToName[mk]
		}
		if matched {
			if _, exists := matchedByKey[mk]; !exists {
				matchedByKey[mk] = t
			}
		}
	}
	for _, t := range elsewhere {
		mk := d.itemKey(parent.ID, childType, t.ScopeTarget)
		if _, exists := matchedByKey[mk]; !exists {
			if _, inCand := candKeyToName[mk]; inCand {
				matchedByKey[mk] = t
			}
		}
	}

	seenKeys := map[string]bool{}
	seenIDs := map[string]bool{}
	out := make([]resolvedChildEntry, 0, len(linked)+len(candKeys))

	for _, t := range linked {
		if seenIDs[t.ID] {
			continue
		}
		mk := d.itemKey(parent.ID, childType, t.ScopeTarget)
		_, inCand := candKeyToName[mk]
		seenIDs[t.ID] = true
		seenKeys[mk] = true
		out = append(out, resolvedChildEntry{Name: t.ScopeTarget, ItemKey: mk, TargetID: t.ID, InCandidates: inCand})
	}
	for _, mk := range candKeys {
		if seenKeys[mk] {
			continue
		}
		seenKeys[mk] = true
		if t, ok := matchedByKey[mk]; ok && !seenIDs[t.ID] {
			seenIDs[t.ID] = true
			out = append(out, resolvedChildEntry{Name: t.ScopeTarget, ItemKey: mk, TargetID: t.ID, InCandidates: true})
		} else {
			out = append(out, resolvedChildEntry{Name: candKeyToName[mk], ItemKey: mk, InCandidates: true})
		}
	}
	for mk, t := range matchedByKey {
		if seenIDs[t.ID] {
			continue
		}
		_, inCand := candKeyToName[mk]
		seenIDs[t.ID] = true
		seenKeys[mk] = true
		out = append(out, resolvedChildEntry{Name: t.ScopeTarget, ItemKey: mk, TargetID: t.ID, InCandidates: inCand})
	}
	return out
}

// loadProgressBatch loads every needed table in O(1) grouped queries using scope_target_id = ANY($1).
func loadProgressBatch(ctx context.Context, rootIDs []string, user *AuthUser) (*progressBatchData, error) {
	cat, err := LoadClientCatalog()
	if err != nil {
		return nil, err
	}
	d := newProgressBatchData(cat)

	allowedIDs, err := AccessibleScopeTargetIDSet(ctx, user)
	if err != nil {
		return nil, err
	}

	// 1. Load requested root targets plus all Wildcard and URL targets (to resolve child trees
	//    and detect restricted target keys so inaccessible targets stay out of candidate lists).
	observeProgressQuery("scope_targets")
	tRows, err := dbPool.Query(ctx, `
		SELECT id::text, type, scope_target, COALESCE(parent_id::text, ''), COALESCE(workflow_id::text, '')
		  FROM scope_targets
		 WHERE id = ANY($1::uuid[]) OR type IN ('Wildcard', 'URL')
		 ORDER BY created_at ASC`, rootIDs)
	if err != nil {
		return nil, err
	}
	defer tRows.Close()

	rootSet := map[string]bool{}
	for _, id := range rootIDs {
		rootSet[id] = true
	}
	for tRows.Next() {
		var r targetRowInfo
		if err := tRows.Scan(&r.ID, &r.Type, &r.ScopeTarget, &r.ParentID, &r.WorkflowID); err != nil {
			return nil, err
		}
		if allowedIDs != nil && !allowedIDs[r.ID] {
			if strings.EqualFold(r.Type, "Wildcard") || strings.EqualFold(r.Type, "URL") {
				ct := "URL"
				if strings.EqualFold(r.Type, "Wildcard") {
					ct = "Wildcard"
				}
				d.restrictedKey[ct][NormalizeNestedItemKey(ct, r.ScopeTarget)] = true
			}
			continue
		}
		d.targetsByID[r.ID] = r
		d.allAccessible = append(d.allAccessible, r)
	}
	if err := tRows.Err(); err != nil {
		return nil, err
	}

	// Determine the reachable target IDs from rootIDs so we only query scan tables for relevant targets.
	companyIDs := make([]string, 0)
	wildcardIDs := make([]string, 0)
	urlIDs := make([]string, 0)
	seenTarget := map[string]bool{}

	addReachable := func(r targetRowInfo) {
		if seenTarget[r.ID] {
			return
		}
		seenTarget[r.ID] = true
		switch strings.ToLower(strings.TrimSpace(r.Type)) {
		case "company":
			companyIDs = append(companyIDs, r.ID)
		case "wildcard":
			wildcardIDs = append(wildcardIDs, r.ID)
		case "url":
			urlIDs = append(urlIDs, r.ID)
		}
	}
	for _, rid := range rootIDs {
		if r, ok := d.targetsByID[rid]; ok {
			addReachable(r)
		}
	}

	if parents := append(slices.Clone(companyIDs), wildcardIDs...); len(parents) > 0 {
		if err := d.loadServerNames(ctx, parents); err != nil {
			return nil, err
		}
	}

	// 2. Batch-collect Company child candidates so we know which Wildcard & URL targets belong to them.
	if len(companyIDs) > 0 {
		observeProgressQuery("company_wildcard_candidates")
		rows, qerr := dbPool.Query(ctx, `
			SELECT scope_target_id::text, domain
			  FROM consolidated_company_domains
			 WHERE scope_target_id = ANY($1::uuid[])
			 ORDER BY domain ASC`, companyIDs)
		if qerr != nil {
			return nil, qerr
		}
		for rows.Next() {
			var pid, dom string
			if rows.Scan(&pid, &dom) == nil {
				d.addCandidate(pid, "Wildcard", dom)
			}
		}
		rows.Close()

		observeProgressQuery("company_url_candidates")
		rows2, qerr2 := dbPool.Query(ctx, `
			SELECT DISTINCT ips.scope_target_id::text, lws.url
			  FROM live_web_servers lws
			  JOIN ip_port_scans ips ON lws.scan_id = ips.scan_id
			 WHERE ips.scope_target_id = ANY($1::uuid[]) AND `+LatestIPPortScanFilter("ips")+` AND lws.url IS NOT NULL AND lws.url <> ''
			 ORDER BY lws.url ASC`, companyIDs)
		if qerr2 != nil {
			return nil, qerr2
		}
		for rows2.Next() {
			var pid, u string
			if rows2.Scan(&pid, &u) == nil {
				d.addCandidate(pid, "URL", u)
			}
		}
		rows2.Close()

		for _, cid := range companyIDs {
			parent := d.targetsByID[cid]
			for _, child := range d.resolveChildrenForParent(parent, "Wildcard") {
				if child.TargetID != "" {
					if tr, ok := d.targetsByID[child.TargetID]; ok {
						addReachable(tr)
					}
				}
			}
			for _, child := range d.resolveChildrenForParent(parent, "URL") {
				if child.TargetID != "" {
					if tr, ok := d.targetsByID[child.TargetID]; ok {
						addReachable(tr)
					}
				}
			}
		}
	}

	// 3. Batch-collect Wildcard child URL candidates so we know which URL targets belong to them.
	if len(wildcardIDs) > 0 {
		observeProgressQuery("wildcard_httpx_candidates")
		rows, qerr := dbPool.Query(ctx, `
			SELECT DISTINCT ON (scope_target_id) scope_target_id::text, COALESCE(result, '')
			  FROM httpx_scans
			 WHERE scope_target_id = ANY($1::uuid[]) AND LOWER(COALESCE(status, '')) IN ('success', 'completed')
			 ORDER BY scope_target_id, created_at DESC`, wildcardIDs)
		if qerr != nil {
			return nil, qerr
		}
		for rows.Next() {
			var pid, res string
			if rows.Scan(&pid, &res) == nil {
				if strings.TrimSpace(res) != "" {
					d.setDataPresent(pid, "live_web_servers", true)
				}
				for _, u := range parseHttpxResultURLs(res) {
					d.addCandidate(pid, "URL", u)
				}
			}
		}
		rows.Close()

		observeProgressQuery("wildcard_target_url_candidates")
		rows2, qerr2 := dbPool.Query(ctx, `
			SELECT DISTINCT scope_target_id::text, url
			  FROM target_urls
			 WHERE scope_target_id = ANY($1::uuid[]) AND url IS NOT NULL AND url <> '' AND NOT COALESCE(no_longer_live, false)
			 ORDER BY url ASC`, wildcardIDs)
		if qerr2 != nil {
			return nil, qerr2
		}
		for rows2.Next() {
			var pid, u string
			if rows2.Scan(&pid, &u) == nil {
				d.setDataPresent(pid, "live_web_servers", true)
				d.addCandidate(pid, "URL", u)
			}
		}
		rows2.Close()

		for _, wid := range wildcardIDs {
			parent := d.targetsByID[wid]
			for _, child := range d.resolveChildrenForParent(parent, "URL") {
				if child.TargetID != "" {
					if tr, ok := d.targetsByID[child.TargetID]; ok {
						addReachable(tr)
					}
				}
			}
		}
	}

	allTargetIDs := make([]string, 0, len(companyIDs)+len(wildcardIDs)+len(urlIDs))
	allTargetIDs = append(allTargetIDs, companyIDs...)
	allTargetIDs = append(allTargetIDs, wildcardIDs...)
	allTargetIDs = append(allTargetIDs, urlIDs...)
	if len(allTargetIDs) == 0 {
		return d, nil
	}

	// 4. Load asset history metadata & counts for all reachable targets in O(1) grouped queries.
	d.assets, err = LoadAssetProgressBatch(ctx, allTargetIDs)
	if err != nil {
		return nil, err
	}

	// 4b. Load custom workflows referenced by any reachable target (plus nested workflow_ids).
	wfIDSet := map[string]bool{}
	for _, tid := range allTargetIDs {
		if wfID := d.targetsByID[tid].WorkflowID; wfID != "" {
			wfIDSet[wfID] = true
		}
	}
	if len(wfIDSet) > 0 {
		if err := d.loadReferencedWorkflows(ctx, wfIDSet); err != nil {
			return nil, err
		}
	}

	// 5. Load workflow_step_marks for all reachable targets in ONE query.
	observeProgressQuery("workflow_step_marks")
	mRows, err := dbPool.Query(ctx, `
		SELECT scope_target_id::text, step_key, item, state, updated_at
		  FROM workflow_step_marks
		 WHERE scope_target_id = ANY($1::uuid[])`, allTargetIDs)
	if err != nil {
		return nil, err
	}
	for mRows.Next() {
		var tid string
		var r progressMarkRow
		if mRows.Scan(&tid, &r.StepKey, &r.Item, &r.State, &r.UpdatedAt) == nil {
			if r.Item == "" {
				if d.marksByTarget[tid] == nil {
					d.marksByTarget[tid] = map[string]progressMarkRow{}
				}
				d.marksByTarget[tid][r.StepKey] = r
			} else {
				if d.itemMarksByTarget[tid] == nil {
					d.itemMarksByTarget[tid] = map[string]map[string]progressMarkRow{}
				}
				if d.itemMarksByTarget[tid][r.StepKey] == nil {
					d.itemMarksByTarget[tid][r.StepKey] = map[string]progressMarkRow{}
				}
				d.itemMarksByTarget[tid][r.StepKey][r.Item] = r
			}
		}
	}
	mRows.Close()

	// 6. Load tool_preferences for all reachable targets + global in ONE query.
	observeProgressQuery("tool_preferences")
	pRows, err := dbPool.Query(ctx, `
		SELECT COALESCE(scope_target_id::text, ''), tool_key
		  FROM tool_preferences
		 WHERE turned_off = TRUE
		   AND (scope_target_id IS NULL OR scope_target_id = ANY($1::uuid[]))`, allTargetIDs)
	if err != nil {
		return nil, err
	}
	for pRows.Next() {
		var tid, toolKey string
		if pRows.Scan(&tid, &toolKey) == nil {
			if tid == "" {
				d.globalTurnedOff[toolKey] = true
			} else {
				if d.turnedOffByTarget[tid] == nil {
					d.turnedOffByTarget[tid] = map[string]bool{}
				}
				d.turnedOffByTarget[tid][toolKey] = true
			}
		}
	}
	pRows.Close()

	// 7. Company batched scan & data queries.
	if len(companyIDs) > 0 {
		if err := d.loadCompanyBatch(ctx, companyIDs); err != nil {
			return nil, err
		}
	}

	// 8. Wildcard batched scan & data queries.
	if len(wildcardIDs) > 0 {
		if err := d.loadWildcardBatch(ctx, wildcardIDs); err != nil {
			return nil, err
		}
	}

	// 9. URL batched scan, vector, manual crawl & data queries.
	if len(urlIDs) > 0 {
		if err := d.loadURLBatch(ctx, urlIDs); err != nil {
			return nil, err
		}
	}

	// 10. Batched custom tools metadata + finished custom_tool_runs across all reachable targets.
	if len(allTargetIDs) > 0 {
		d.loadCustomToolsBatch(ctx, allTargetIDs)
	}

	return d, nil
}

func (d *progressBatchData) loadCustomToolsBatch(ctx context.Context, targetIDs []string) {
	if toolsMap, err := loadAllCustomToolsMap(ctx, dbPool); err == nil {
		d.customToolsByID = toolsMap
	}
	observeProgressQuery("custom_tool_runs")
	rows, err := dbPool.Query(ctx, `
		SELECT scope_target_id::text, step_key, COALESCE(status, ''), MAX(COALESCE(finished_at, created_at))
		  FROM custom_tool_runs
		 WHERE scope_target_id = ANY($1::uuid[])
		 GROUP BY 1, 2, 3`, targetIDs)
	if err != nil {
		return
	}
	defer rows.Close()
	for rows.Next() {
		var tid, stepKey, status string
		var finAt time.Time
		if rows.Scan(&tid, &stepKey, &status, &finAt) != nil {
			continue
		}
		if !activityStatusFinished("custom_tool", status, false, "") {
			continue
		}
		if d.customToolDone[tid] == nil {
			d.customToolDone[tid] = map[string]time.Time{}
		}
		if prev, ok := d.customToolDone[tid][stepKey]; !ok || finAt.After(prev) {
			d.customToolDone[tid][stepKey] = finAt
		}
	}
}

func (d *progressBatchData) loadReferencedWorkflows(ctx context.Context, seedIDs map[string]bool) error {
	pending := make([]string, 0, len(seedIDs))
	for id := range seedIDs {
		pending = append(pending, id)
	}
	// Up to 5 levels of workflow references.
	for depth := 0; depth < 6 && len(pending) > 0; depth++ {
		observeProgressQuery("custom_workflows")
		rows, err := dbPool.Query(ctx, `
			SELECT id::text, name, base, steps
			  FROM custom_workflows
			 WHERE id = ANY($1::uuid[])`, pending)
		if err != nil {
			return err
		}
		var nextPending []string
		for rows.Next() {
			var wf CustomWorkflow
			var rawSteps []byte
			if err := rows.Scan(&wf.ID, &wf.Name, &wf.Base, &rawSteps); err != nil {
				rows.Close()
				return err
			}
			_ = json.Unmarshal(rawSteps, &wf.Steps)
			d.workflowsByID[wf.ID] = wf
			for _, st := range wf.Steps {
				if st.WorkflowID != nil && *st.WorkflowID != "" {
					if _, loaded := d.workflowsByID[*st.WorkflowID]; !loaded {
						nextPending = append(nextPending, *st.WorkflowID)
					}
				}
			}
		}
		rows.Close()
		pending = nextPending
	}
	return nil
}

func (d *progressBatchData) loadCompanyBatch(ctx context.Context, companyIDs []string) error {
	observeProgressQuery("company_scans")
	rows, err := dbPool.Query(ctx, `
		SELECT 'amass_intel', scope_target_id::text, COALESCE(status, ''), MIN(COALESCE(finished_at, created_at)), MAX(COALESCE(finished_at, created_at)), MAX(created_at)
		  FROM amass_intel_scans WHERE scope_target_id = ANY($1::uuid[]) GROUP BY 2, 3
		UNION ALL
		SELECT 'metabigor_company', scope_target_id::text, COALESCE(status, ''), MIN(COALESCE(finished_at, created_at)), MAX(COALESCE(finished_at, created_at)), MAX(created_at)
		  FROM metabigor_company_scans WHERE scope_target_id = ANY($1::uuid[]) GROUP BY 2, 3
		UNION ALL
		SELECT 'ip_port_scan', scope_target_id::text, COALESCE(status, ''), MIN(COALESCE(finished_at, created_at)), MAX(COALESCE(finished_at, created_at)), MAX(created_at)
		  FROM ip_port_scans WHERE scope_target_id = ANY($1::uuid[]) GROUP BY 2, 3
		UNION ALL
		SELECT 'company_metadata', scope_target_id::text, COALESCE(status, ''), MIN(COALESCE(finished_at, created_at)), MAX(COALESCE(finished_at, created_at)), MAX(created_at)
		  FROM company_metadata_scans WHERE scope_target_id = ANY($1::uuid[]) GROUP BY 2, 3
		UNION ALL
		SELECT 'ctl_company', scope_target_id::text, COALESCE(status, ''), MIN(COALESCE(finished_at, created_at)), MAX(COALESCE(finished_at, created_at)), MAX(created_at)
		  FROM ctl_company_scans WHERE scope_target_id = ANY($1::uuid[]) GROUP BY 2, 3
		UNION ALL
		SELECT 'securitytrails_company', scope_target_id::text, COALESCE(status, ''), MIN(COALESCE(finished_at, created_at)), MAX(COALESCE(finished_at, created_at)), MAX(created_at)
		  FROM securitytrails_company_scans WHERE scope_target_id = ANY($1::uuid[]) GROUP BY 2, 3
		UNION ALL
		SELECT 'github_recon', scope_target_id::text, COALESCE(status, ''), MIN(COALESCE(finished_at, created_at)), MAX(COALESCE(finished_at, created_at)), MAX(created_at)
		  FROM github_recon_scans WHERE scope_target_id = ANY($1::uuid[]) GROUP BY 2, 3
		UNION ALL
		SELECT 'shodan_company', scope_target_id::text, COALESCE(status, ''), MIN(COALESCE(finished_at, created_at)), MAX(COALESCE(finished_at, created_at)), MAX(created_at)
		  FROM shodan_company_scans WHERE scope_target_id = ANY($1::uuid[]) GROUP BY 2, 3
		UNION ALL
		SELECT 'censys_company', scope_target_id::text, COALESCE(status, ''), MIN(COALESCE(finished_at, created_at)), MAX(COALESCE(finished_at, created_at)), MAX(created_at)
		  FROM censys_company_scans WHERE scope_target_id = ANY($1::uuid[]) GROUP BY 2, 3
		UNION ALL
		SELECT 'investigate', scope_target_id::text, COALESCE(status, ''), MIN(COALESCE(finished_at, created_at)), MAX(COALESCE(finished_at, created_at)), MAX(created_at)
		  FROM investigate_scans WHERE scope_target_id = ANY($1::uuid[]) GROUP BY 2, 3
		UNION ALL
		SELECT 'amass_enum_company', scope_target_id::text, COALESCE(status, ''), MIN(COALESCE(finished_at, created_at)), MAX(COALESCE(finished_at, created_at)), MAX(created_at)
		  FROM amass_enum_company_scans WHERE scope_target_id = ANY($1::uuid[]) GROUP BY 2, 3
		UNION ALL
		SELECT 'dnsx_company', scope_target_id::text, COALESCE(status, ''), MIN(COALESCE(finished_at, created_at)), MAX(COALESCE(finished_at, created_at)), MAX(created_at)
		  FROM dnsx_company_scans WHERE scope_target_id = ANY($1::uuid[]) GROUP BY 2, 3
		UNION ALL
		SELECT 'cloud_enum', scope_target_id::text, COALESCE(status, ''), MIN(COALESCE(finished_at, created_at)), MAX(COALESCE(finished_at, created_at)), MAX(created_at)
		  FROM cloud_enum_scans WHERE scope_target_id = ANY($1::uuid[]) GROUP BY 2, 3
		UNION ALL
		SELECT 'katana_company', scope_target_id::text, COALESCE(status, ''), MIN(COALESCE(finished_at, created_at)), MAX(COALESCE(finished_at, created_at)), MAX(created_at)
		  FROM katana_company_scans WHERE scope_target_id = ANY($1::uuid[]) GROUP BY 2, 3
		UNION ALL
		SELECT 'investigate_fqdns', scope_target_id::text, COALESCE(status, ''), MIN(COALESCE(finished_at, created_at)), MAX(COALESCE(finished_at, created_at)), MAX(created_at)
		  FROM fqdn_investigation_runs WHERE scope_target_id = ANY($1::uuid[]) GROUP BY 2, 3
		UNION ALL
		SELECT 'nuclei', scope_target_id::text, COALESCE(status, ''), MIN(COALESCE(finished_at, created_at)), MAX(COALESCE(finished_at, created_at)), MAX(created_at)
		  FROM nuclei_scans WHERE scope_target_id = ANY($1::uuid[]) GROUP BY 2, 3`, companyIDs)
	if err != nil {
		return err
	}
	for rows.Next() {
		var kind, tid, status string
		var minFin, maxFin, maxCreated *time.Time
		if rows.Scan(&kind, &tid, &status, &minFin, &maxFin, &maxCreated) == nil {
			if activityStatusFinished(kind, status, false, "") {
				var c, f time.Time
				if maxCreated != nil {
					c = *maxCreated
				}
				if maxFin != nil {
					f = *maxFin
				}
				d.recordScanFinish(tid, kind, c, f)
				if minFin != nil {
					s := d.scanDone[tid][kind]
					if s.EarliestFinishAt.IsZero() || minFin.Before(s.EarliestFinishAt) {
						s.EarliestFinishAt = *minFin
						d.scanDone[tid][kind] = s
					}
				}
			}
		}
	}
	rows.Close()

	// Company data presence & auto-consolidate proof from existing rows.
	observeProgressQuery("company_data")
	dRows, err := dbPool.Query(ctx, `
		SELECT 'network_ranges', scope_target_id::text, MAX(created_at)
		  FROM consolidated_network_ranges WHERE scope_target_id = ANY($1::uuid[]) GROUP BY 2
		UNION ALL
		SELECT 'onprem_live_web_servers', ips.scope_target_id::text, MAX(ips.created_at)
		  FROM live_web_servers lws JOIN ip_port_scans ips ON lws.scan_id = ips.scan_id
		 WHERE ips.scope_target_id = ANY($1::uuid[]) AND `+LatestIPPortScanFilter("ips")+` GROUP BY 2
		UNION ALL
		SELECT 'consolidated_root_domains', scope_target_id::text, MAX(created_at)
		  FROM consolidated_company_domains WHERE scope_target_id = ANY($1::uuid[]) GROUP BY 2
		UNION ALL
		SELECT 'attack_surface_assets', scope_target_id::text, MAX(created_at)
		  FROM consolidated_attack_surface_assets WHERE scope_target_id = ANY($1::uuid[]) GROUP BY 2`, companyIDs)
	if err != nil {
		return err
	}
	for dRows.Next() {
		var key, tid string
		var ts *time.Time
		if dRows.Scan(&key, &tid, &ts) == nil {
			d.setDataPresent(tid, key, true)
			var at time.Time
			if ts != nil {
				at = *ts
			}
			switch key {
			case "network_ranges":
				d.recordScanFinish(tid, "auto:consolidate_network_ranges", at, at)
			case "consolidated_root_domains":
				d.recordScanFinish(tid, "auto:consolidate_company_domains", at, at)
			case "attack_surface_assets":
				d.recordScanFinish(tid, "auto:consolidate_attack_surface", at, at)
			}
		}
	}
	dRows.Close()

	// Root domains existence (same sources as CollectCompanyRootDomains; companyIDs is normally 1).
	for _, cid := range companyIDs {
		observeProgressQuery("company_root_domains")
		doms, derr := CollectCompanyRootDomains(ctx, dbPool, cid)
		if derr == nil && len(doms) > 0 {
			d.setDataPresent(cid, "root_domains", true)
		}
	}
	return nil
}

func (d *progressBatchData) loadWildcardBatch(ctx context.Context, wildcardIDs []string) error {
	observeProgressQuery("wildcard_scans")
	rows, err := dbPool.Query(ctx, `
		SELECT 'amass', scope_target_id::text, COALESCE(status, ''), FALSE, MIN(COALESCE(finished_at, created_at)), MAX(COALESCE(finished_at, created_at)), MAX(created_at), FALSE
		  FROM amass_scans WHERE scope_target_id = ANY($1::uuid[]) GROUP BY 2, 3
		UNION ALL
		SELECT 'sublist3r', scope_target_id::text, COALESCE(status, ''), FALSE, MIN(COALESCE(finished_at, created_at)), MAX(COALESCE(finished_at, created_at)), MAX(created_at), FALSE
		  FROM sublist3r_scans WHERE scope_target_id = ANY($1::uuid[]) GROUP BY 2, 3
		UNION ALL
		SELECT 'assetfinder', scope_target_id::text, COALESCE(status, ''), FALSE, MIN(COALESCE(finished_at, created_at)), MAX(COALESCE(finished_at, created_at)), MAX(created_at), FALSE
		  FROM assetfinder_scans WHERE scope_target_id = ANY($1::uuid[]) GROUP BY 2, 3
		UNION ALL
		SELECT 'gau', scope_target_id::text, COALESCE(status, ''), FALSE, MIN(COALESCE(finished_at, created_at)), MAX(COALESCE(finished_at, created_at)), MAX(created_at), FALSE
		  FROM gau_scans WHERE scope_target_id = ANY($1::uuid[]) GROUP BY 2, 3
		UNION ALL
		SELECT 'ctl', scope_target_id::text, COALESCE(status, ''), FALSE, MIN(COALESCE(finished_at, created_at)), MAX(COALESCE(finished_at, created_at)), MAX(created_at), FALSE
		  FROM ctl_scans WHERE scope_target_id = ANY($1::uuid[]) GROUP BY 2, 3
		UNION ALL
		SELECT 'subfinder', scope_target_id::text, COALESCE(status, ''), FALSE, MIN(COALESCE(finished_at, created_at)), MAX(COALESCE(finished_at, created_at)), MAX(created_at), FALSE
		  FROM subfinder_scans WHERE scope_target_id = ANY($1::uuid[]) GROUP BY 2, 3
		UNION ALL
		SELECT 'httpx', scope_target_id::text, COALESCE(status, ''), FALSE, MIN(COALESCE(finished_at, created_at)), MAX(COALESCE(finished_at, created_at)), MAX(created_at),
		       BOOL_OR(NULLIF(BTRIM(COALESCE(result, '')), '') IS NOT NULL)
		  FROM httpx_scans WHERE scope_target_id = ANY($1::uuid[]) GROUP BY 2, 3
		UNION ALL
		SELECT 'shuffledns', scope_target_id::text, COALESCE(status, ''), FALSE, MIN(COALESCE(finished_at, created_at)), MAX(COALESCE(finished_at, created_at)), MAX(created_at),
		       BOOL_OR(NULLIF(BTRIM(COALESCE(result, '')), '') IS NOT NULL)
		  FROM shuffledns_scans WHERE scope_target_id = ANY($1::uuid[]) GROUP BY 2, 3
		UNION ALL
		SELECT 'cewl', scope_target_id::text, COALESCE(status, ''), FALSE, MIN(COALESCE(finished_at, created_at)), MAX(COALESCE(finished_at, created_at)), MAX(created_at),
		       BOOL_OR(NULLIF(BTRIM(COALESCE(result, '')), '') IS NOT NULL)
		  FROM cewl_scans WHERE scope_target_id = ANY($1::uuid[]) GROUP BY 2, 3
		UNION ALL
		SELECT 'shufflednscustom', scope_target_id::text, COALESCE(status, ''), FALSE, MIN(COALESCE(finished_at, created_at)), MAX(COALESCE(finished_at, created_at)), MAX(created_at),
		       BOOL_OR(NULLIF(BTRIM(COALESCE(result, '')), '') IS NOT NULL)
		  FROM shufflednscustom_scans WHERE scope_target_id = ANY($1::uuid[]) GROUP BY 2, 3
		UNION ALL
		SELECT 'gospider', scope_target_id::text, COALESCE(status, ''), FALSE, MIN(COALESCE(finished_at, created_at)), MAX(COALESCE(finished_at, created_at)), MAX(created_at),
		       BOOL_OR(NULLIF(BTRIM(COALESCE(result, '')), '') IS NOT NULL)
		  FROM gospider_scans WHERE scope_target_id = ANY($1::uuid[]) GROUP BY 2, 3
		UNION ALL
		SELECT 'subdomainizer', scope_target_id::text, COALESCE(status, ''), FALSE, MIN(COALESCE(finished_at, created_at)), MAX(COALESCE(finished_at, created_at)), MAX(created_at),
		       BOOL_OR(NULLIF(BTRIM(COALESCE(result, '')), '') IS NOT NULL)
		  FROM subdomainizer_scans WHERE scope_target_id = ANY($1::uuid[]) GROUP BY 2, 3
		UNION ALL
		SELECT 'metadata', scope_target_id::text, COALESCE(status, ''), COALESCE(cancel_requested, FALSE), MIN(COALESCE(finished_at, created_at)), MAX(COALESCE(finished_at, created_at)), MAX(created_at), FALSE
		  FROM metadata_scans WHERE scope_target_id = ANY($1::uuid[]) GROUP BY 2, 3, 4
		UNION ALL
		SELECT 'nuclei', scope_target_id::text, COALESCE(status, ''), FALSE, MIN(COALESCE(finished_at, created_at)), MAX(COALESCE(finished_at, created_at)), MAX(created_at), FALSE
		  FROM nuclei_scans WHERE scope_target_id = ANY($1::uuid[]) GROUP BY 2, 3`, wildcardIDs)
	if err != nil {
		return err
	}
	for rows.Next() {
		var kind, tid, status string
		var cancelReq, hasResult bool
		var minFin, maxFin, maxCreated *time.Time
		if rows.Scan(&kind, &tid, &status, &cancelReq, &minFin, &maxFin, &maxCreated, &hasResult) == nil {
			if activityStatusFinished(kind, status, cancelReq, "") {
				var c, f time.Time
				if maxCreated != nil {
					c = *maxCreated
				}
				if maxFin != nil {
					f = *maxFin
				}
				d.recordScanFinish(tid, kind, c, f)
				if minFin != nil {
					s := d.scanDone[tid][kind]
					if s.EarliestFinishAt.IsZero() || minFin.Before(s.EarliestFinishAt) {
						s.EarliestFinishAt = *minFin
						d.scanDone[tid][kind] = s
					}
				}
				if hasResult {
					switch kind {
					case "shuffledns", "cewl", "shufflednscustom":
						d.setDataPresent(tid, "brute_force_results", true)
					case "gospider", "subdomainizer":
						d.setDataPresent(tid, "crawl_results", true)
					}
				}
			}
		}
	}
	rows.Close()

	observeProgressQuery("wildcard_consolidated_subdomains")
	cRows, err := dbPool.Query(ctx, `
		SELECT scope_target_id::text, MAX(created_at)
		  FROM consolidated_subdomains
		 WHERE scope_target_id = ANY($1::uuid[])
		 GROUP BY 1`, wildcardIDs)
	if err != nil {
		return err
	}
	for cRows.Next() {
		var tid string
		var ts *time.Time
		if cRows.Scan(&tid, &ts) == nil && ts != nil {
			d.consolidateSubAt[tid] = *ts
		}
	}
	cRows.Close()
	return nil
}

func (d *progressBatchData) loadURLBatch(ctx context.Context, urlIDs []string) error {
	observeProgressQuery("url_scans")
	rows, err := dbPool.Query(ctx, `
		SELECT 'waf_probe', scope_target_id::text, COALESCE(status, ''), FALSE, MAX(COALESCE(finished_at, created_at)), MAX(created_at)
		  FROM waf_probe_scans WHERE scope_target_id = ANY($1::uuid[]) GROUP BY 2, 3
		UNION ALL
		SELECT 'flow_detection', scope_target_id::text, COALESCE(status, ''), FALSE, MAX(COALESCE(finished_at, created_at)), MAX(created_at)
		  FROM flow_detection_runs WHERE scope_target_id = ANY($1::uuid[]) GROUP BY 2, 3
		UNION ALL
		SELECT 'waybackurls', scope_target_id::text, COALESCE(status, ''), FALSE, MAX(COALESCE(finished_at, created_at)), MAX(created_at)
		  FROM waybackurls_scans WHERE scope_target_id = ANY($1::uuid[]) GROUP BY 2, 3
		UNION ALL
		SELECT 'linkfinder_url', scope_target_id::text, COALESCE(status, ''), FALSE, MAX(COALESCE(finished_at, created_at)), MAX(created_at)
		  FROM linkfinder_url_scans WHERE scope_target_id = ANY($1::uuid[]) GROUP BY 2, 3
		UNION ALL
		SELECT 'gau_url', scope_target_id::text, COALESCE(status, ''), FALSE, MAX(COALESCE(finished_at, created_at)), MAX(created_at)
		  FROM gau_url_scans WHERE scope_target_id = ANY($1::uuid[]) GROUP BY 2, 3
		UNION ALL
		SELECT 'katana_url', scope_target_id::text, COALESCE(status, ''), FALSE, MAX(COALESCE(finished_at, created_at)), MAX(created_at)
		  FROM katana_url_scans WHERE scope_target_id = ANY($1::uuid[]) GROUP BY 2, 3
		UNION ALL
		SELECT 'gospider_url', scope_target_id::text, COALESCE(status, ''), FALSE, MAX(COALESCE(finished_at, created_at)), MAX(created_at)
		  FROM gospider_url_scans WHERE scope_target_id = ANY($1::uuid[]) GROUP BY 2, 3
		UNION ALL
		SELECT 'endpoint_consolidation', scope_target_id::text, COALESCE(status, ''), FALSE, MAX(COALESCE(finished_at, updated_at, created_at)), MAX(created_at)
		  FROM endpoint_consolidation_runs WHERE scope_target_id = ANY($1::uuid[]) GROUP BY 2, 3
		UNION ALL
		SELECT 'endpoint_scan', scope_target_id::text, COALESCE(status, ''), FALSE, MAX(COALESCE(finished_at, created_at)), MAX(created_at)
		  FROM endpoint_scan_runs WHERE scope_target_id = ANY($1::uuid[]) GROUP BY 2, 3
		UNION ALL
		SELECT 'arjun', scope_target_id::text, COALESCE(status, ''), FALSE, MAX(COALESCE(finished_at, created_at)), MAX(created_at)
		  FROM arjun_scans WHERE scope_target_id = ANY($1::uuid[]) GROUP BY 2, 3
		UNION ALL
		SELECT 'x8', scope_target_id::text, COALESCE(status, ''), FALSE, MAX(COALESCE(finished_at, created_at)), MAX(created_at)
		  FROM x8_scans WHERE scope_target_id = ANY($1::uuid[]) GROUP BY 2, 3
		UNION ALL
		SELECT 'fuzz_run', scope_target_id::text, COALESCE(status, ''), COALESCE(cancel_requested, FALSE), MAX(COALESCE(finished_at, created_at)), MAX(created_at)
		  FROM fuzz_runs WHERE scope_target_id = ANY($1::uuid[]) GROUP BY 2, 3, 4
		UNION ALL
		SELECT 'ffuf_url', scope_target_id::text, COALESCE(status, ''), FALSE, MAX(COALESCE(finished_at, created_at)), MAX(created_at)
		  FROM ffuf_url_scans WHERE scope_target_id = ANY($1::uuid[]) GROUP BY 2, 3
		UNION ALL
		SELECT 'ffuf', scope_target_id::text, COALESCE(status, ''), FALSE, MAX(COALESCE(finished_at, created_at)), MAX(created_at)
		  FROM ffuf_scans WHERE scope_target_id = ANY($1::uuid[]) GROUP BY 2, 3
		UNION ALL
		SELECT 'reflection_probe', scope_target_id::text, COALESCE(status, ''), COALESCE(cancel_requested, FALSE), MAX(COALESCE(finished_at, completed_at, created_at)), MAX(created_at)
		  FROM vector_reflection_runs WHERE scope_target_id = ANY($1::uuid[]) GROUP BY 2, 3, 4
		UNION ALL
		SELECT 'triage_run', scope_target_id::text, COALESCE(status, ''), COALESCE(cancel_requested, FALSE), MAX(COALESCE(finished_at, completed_at, created_at)), MAX(created_at)
		  FROM triage_runs WHERE scope_target_id = ANY($1::uuid[]) GROUP BY 2, 3, 4`, urlIDs)
	if err != nil {
		return err
	}
	for rows.Next() {
		var kind, tid, status string
		var cancelReq bool
		var maxFin, maxCreated *time.Time
		if rows.Scan(&kind, &tid, &status, &cancelReq, &maxFin, &maxCreated) == nil {
			if activityStatusFinished(kind, status, cancelReq, "") {
				var c, f time.Time
				if maxCreated != nil {
					c = *maxCreated
				}
				if maxFin != nil {
					f = *maxFin
				}
				d.recordScanFinish(tid, kind, c, f)
			}
		}
	}
	rows.Close()

	// Vector scans grouped by (scope_target_id, category, tool, status, cancel_requested).
	observeProgressQuery("url_vector_scans")
	vRows, err := dbPool.Query(ctx, `
		SELECT scope_target_id::text, COALESCE(category, ''), COALESCE(tool, ''), COALESCE(status, ''),
		       COALESCE(cancel_requested, FALSE), MAX(COALESCE(finished_at, completed_at, created_at))
		  FROM vector_scans
		 WHERE scope_target_id = ANY($1::uuid[])
		 GROUP BY 1, 2, 3, 4, 5`, urlIDs)
	if err != nil {
		return err
	}
	for vRows.Next() {
		var tid, cat, tool, status string
		var cancelReq bool
		var maxFin *time.Time
		if vRows.Scan(&tid, &cat, &tool, &status, &cancelReq, &maxFin) == nil {
			if activityStatusFinished("vector_scan", status, cancelReq, "") {
				if d.vectorDone[tid] == nil {
					d.vectorDone[tid] = map[string]time.Time{}
				}
				key := strings.ToLower(strings.TrimSpace(cat)) + "|" + strings.ToLower(strings.TrimSpace(tool))
				var f time.Time
				if maxFin != nil {
					f = *maxFin
				}
				if prev, ok := d.vectorDone[tid][key]; !ok || f.After(prev) {
					d.vectorDone[tid][key] = f
				}
			}
		}
	}
	vRows.Close()

	// Manual crawl sessions: finished session with at least one captured request.
	observeProgressQuery("url_manual_crawl")
	mcRows, err := dbPool.Query(ctx, `
		SELECT scope_target_id::text, MAX(COALESCE(ended_at, created_at))
		  FROM manual_crawl_sessions
		 WHERE scope_target_id = ANY($1::uuid[])
		   AND LOWER(COALESCE(status, '')) IN ('completed', 'stopped')
		   AND COALESCE(request_count, 0) > 0
		 GROUP BY 1`, urlIDs)
	if err != nil {
		return err
	}
	for mcRows.Next() {
		var tid string
		var ts *time.Time
		if mcRows.Scan(&tid, &ts) == nil && ts != nil {
			d.manualCrawlDone[tid] = *ts
		}
	}
	mcRows.Close()

	// Requests sent by hand: from the repeater, which saves the answer with the version, and by a run
	// of a built flow.
	observeProgressQuery("url_replay")
	rpRows, err := dbPool.Query(ctx, `
		SELECT 'replay', scope_target_id::text, MAX(response_at)
		  FROM replay_request_versions
		 WHERE scope_target_id = ANY($1::uuid[]) AND response_at IS NOT NULL GROUP BY 2
		UNION ALL
		SELECT 'built_flow', f.scope_target_id::text, MAX(r.started_at)::timestamptz
		  FROM request_flow_runs r JOIN request_flows f ON f.id = r.request_flow_id
		 WHERE f.scope_target_id = ANY($1::uuid[]) AND r.requests_sent > 0 GROUP BY 2`, urlIDs)
	if err != nil {
		return err
	}
	for rpRows.Next() {
		var kind, tid string
		var ts *time.Time
		if rpRows.Scan(&kind, &tid, &ts) != nil || ts == nil {
			continue
		}
		if kind == "replay" {
			d.replayDone[tid] = *ts
		} else {
			d.builtFlowDone[tid] = *ts
		}
	}
	rpRows.Close()

	// URL data existence + attack vector consolidation proof from existing rows.
	batchParamElig := strings.Replace(ParamEnumEligibility, "scope_target_id = $1", "scope_target_id = ANY($1::uuid[])", 1)
	observeProgressQuery("url_data")
	uRows, err := dbPool.Query(ctx, `
		SELECT 'valid_endpoints', scope_target_id::text, MAX(last_seen)
		  FROM consolidated_url_endpoints WHERE `+batchParamElig+` GROUP BY 2
		UNION ALL
		SELECT 'attack_vectors', scope_target_id::text, MAX(last_seen)
		  FROM attack_vectors WHERE scope_target_id = ANY($1::uuid[]) AND deleted_at IS NULL GROUP BY 2`, urlIDs)
	if err != nil {
		return err
	}
	for uRows.Next() {
		var key, tid string
		var ts *time.Time
		if uRows.Scan(&key, &tid, &ts) == nil {
			d.setDataPresent(tid, key, true)
			if key == "attack_vectors" {
				var at time.Time
				if ts != nil {
					at = *ts
				}
				d.recordScanFinish(tid, "auto:consolidate_attack_vectors", at, at)
			}
		}
	}
	uRows.Close()
	return nil
}

func earliestFinishAcross(scans map[string]scanFinishSummary, kinds ...string) time.Time {
	var best time.Time
	for _, k := range kinds {
		s, ok := scans[k]
		if !ok || !s.Done || s.EarliestFinishAt.IsZero() {
			continue
		}
		if best.IsZero() || s.EarliestFinishAt.Before(best) {
			best = s.EarliestFinishAt
		}
	}
	return best
}

func (d *progressBatchData) evaluateStepProof(targetID string, step LessonStepDef) (bool, *time.Time) {
	scans := d.scanDone[targetID]
	switch {
	case step.ManualCrawl, step.RequestReplay, step.BuiltFlowRun:
		done := d.manualCrawlDone
		if step.RequestReplay {
			done = d.replayDone
		} else if step.BuiltFlowRun {
			done = d.builtFlowDone
		}
		if ts, ok := done[targetID]; ok {
			t := ts
			return true, &t
		}
		if m, ok := d.getMark(targetID, step.Key); ok && m.State == "done" {
			t := m.UpdatedAt
			return true, &t
		}
		return false, nil

	case step.Type == "hand":
		if m, ok := d.getMark(targetID, step.Key); ok && m.State == "done" {
			t := m.UpdatedAt
			return true, &t
		}
		return false, nil

	case step.VectorTool != "":
		if vm := d.vectorDone[targetID]; vm != nil {
			key := strings.ToLower(step.VectorCategory) + "|" + strings.ToLower(step.VectorTool)
			if ts, ok := vm[key]; ok {
				t := ts
				return true, &t
			}
		}
		return false, nil

	case step.WildcardRound > 0 && step.AutoKind == "consolidate_subdomains":
		// Latest consolidation time is max(consolidated_subdomains.created_at, any wildcard consolidate done mark).
		var latest time.Time
		if ts, ok := d.consolidateSubAt[targetID]; ok && ts.After(latest) {
			latest = ts
		}
		for _, mk := range []string{
			"wildcard/consolidate-round-1/consolidate",
			"wildcard/consolidate-round-2/consolidate",
			"wildcard/consolidate-round-3/consolidate",
		} {
			if m, ok := d.getMark(targetID, mk); ok && m.State == "done" && m.UpdatedAt.After(latest) {
				latest = m.UpdatedAt
			}
		}
		if latest.IsZero() {
			return false, nil
		}
		switch step.WildcardRound {
		case 1:
			t := latest
			return true, &t
		case 2:
			bfAt := earliestFinishAcross(scans, "shuffledns", "cewl", "shufflednscustom")
			if !bfAt.IsZero() && latest.After(bfAt) {
				t := latest
				return true, &t
			}
			return false, nil
		case 3:
			jsAt := earliestFinishAcross(scans, "gospider", "subdomainizer")
			if !jsAt.IsZero() && latest.After(jsAt) {
				t := latest
				return true, &t
			}
			return false, nil
		}
		return false, nil

	case step.WildcardRound > 0 && len(step.ScanKinds) == 1 && step.ScanKinds[0] == "httpx":
		s, ok := scans["httpx"]
		if !ok || !s.Done {
			return false, nil
		}
		switch step.WildcardRound {
		case 1:
			t := s.LatestFinishAt
			return true, &t
		case 2:
			bfAt := earliestFinishAcross(scans, "shuffledns", "cewl", "shufflednscustom")
			if !bfAt.IsZero() && s.LatestCreatedAt.After(bfAt) {
				t := s.LatestFinishAt
				return true, &t
			}
			return false, nil
		case 3:
			jsAt := earliestFinishAcross(scans, "gospider", "subdomainizer")
			if !jsAt.IsZero() && s.LatestCreatedAt.After(jsAt) {
				t := s.LatestFinishAt
				return true, &t
			}
			return false, nil
		}
		return false, nil

	case step.Type == "auto":
		// Proof from either scan table (e.g. endpoint_consolidation), existing consolidated rows,
		// or the server-written done mark (which covers 0-row consolidations).
		var latest time.Time
		found := false
		for _, k := range step.ScanKinds {
			if s, ok := scans[k]; ok && s.Done {
				found = true
				if s.LatestFinishAt.After(latest) {
					latest = s.LatestFinishAt
				}
			}
		}
		if step.AutoKind != "" {
			if s, ok := scans["auto:"+step.AutoKind]; ok && s.Done {
				found = true
				if s.LatestFinishAt.After(latest) {
					latest = s.LatestFinishAt
				}
			}
		}
		if m, ok := d.getMark(targetID, step.Key); ok && m.State == "done" {
			found = true
			if m.UpdatedAt.After(latest) {
				latest = m.UpdatedAt
			}
		}
		if found {
			t := latest
			return true, &t
		}
		return false, nil

	default:
		var latest time.Time
		found := false
		for _, k := range step.ScanKinds {
			if s, ok := scans[k]; ok && s.Done {
				found = true
				if s.LatestFinishAt.After(latest) {
					latest = s.LatestFinishAt
				}
			}
		}
		if found {
			t := latest
			return true, &t
		}
		return false, nil
	}
}

type effectiveSection struct {
	CatalogSection
	StepKind      string // "" (built-in) | "manual" | "workflow" | "custom"
	StepParent    string
	StepAfter     []string
	TitleOverride string
	Note          string
	SourceWfID    string
	OffTools      map[string]bool
	MovedTools    []string
	CustomTools   []CustomStepToolRef
	OwnTools      []CustomStepToolRef
	ChildWfID     *string
}

func (d *progressBatchData) effectiveSectionsForWorkflow(base string, workflowID string) ([]effectiveSection, *string) {
	base = strings.ToLower(strings.TrimSpace(base))
	baseSections := d.sectionsByWf[base]
	if workflowID == "" {
		out := make([]effectiveSection, 0, len(baseSections))
		for _, sec := range baseSections {
			out = append(out, effectiveSection{CatalogSection: sec})
		}
		return out, nil
	}
	wf, ok := d.workflowsByID[workflowID]
	if !ok || !strings.EqualFold(wf.Base, base) {
		out := make([]effectiveSection, 0, len(baseSections))
		for _, sec := range baseSections {
			out = append(out, effectiveSection{CatalogSection: sec})
		}
		return out, nil
	}
	byID := map[string]CatalogSection{}
	for _, sec := range baseSections {
		byID[sec.ID] = sec
	}
	out := make([]effectiveSection, 0, len(wf.Steps))
	for _, st := range wf.Steps {
		kind := strings.ToLower(strings.TrimSpace(st.Kind))
		stParent := ""
		if st.Parent != nil {
			stParent = strings.TrimSpace(*st.Parent)
		}
		switch kind {
		case "manual":
			title := strings.TrimSpace(st.Title)
			if title == "" {
				title = st.ID
			}
			cat := strings.ToLower(strings.TrimSpace(st.Category))
			if !ValidLessonCategory(cat) {
				cat = DefaultCategoryForBase(base)
			}
			out = append(out, effectiveSection{
				CatalogSection: CatalogSection{ID: st.ID, Title: title, Category: cat, Kind: "manual"},
				StepKind:       "manual",
				StepParent:     stParent,
				StepAfter:      st.After,
				TitleOverride:  title,
				Note:           st.Note,
				SourceWfID:     wf.ID,
			})

		case "custom":
			title := strings.TrimSpace(st.Title)
			if title == "" {
				title = st.ID
			}
			cat := strings.ToLower(strings.TrimSpace(st.Category))
			if !ValidLessonCategory(cat) {
				cat = DefaultCategoryForBase(base)
			}
			out = append(out, effectiveSection{
				CatalogSection: CatalogSection{ID: st.ID, Title: title, Category: cat, Kind: "custom"},
				StepKind:       "custom",
				StepParent:     stParent,
				StepAfter:      st.After,
				TitleOverride:  title,
				Note:           st.Note,
				SourceWfID:     wf.ID,
				MovedTools:     st.MovedTools,
				CustomTools:    st.Tools,
			})

		case "workflow":
			if st.WorkflowID == nil || strings.TrimSpace(*st.WorkflowID) == "" {
				continue
			}
			refID := strings.TrimSpace(*st.WorkflowID)
			refWf, exists := d.workflowsByID[refID]
			if !exists || !strings.EqualFold(refWf.Base, base) {
				continue
			}
			title := strings.TrimSpace(st.Title)
			if title == "" {
				title = refWf.Name
			}
			refCopy := refID
			out = append(out, effectiveSection{
				CatalogSection: CatalogSection{ID: st.ID, Title: title, Kind: "workflow"},
				StepKind:       "workflow",
				StepParent:     stParent,
				StepAfter:      st.After,
				TitleOverride:  title,
				SourceWfID:     wf.ID,
				ChildWfID:      &refCopy,
			})

		default:
			sec, ok := byID[st.ID]
			if !ok {
				continue
			}
			off := map[string]bool{}
			for _, tk := range st.OffTools {
				off[tk] = true
			}
			title := sec.Title
			if strings.TrimSpace(st.Title) != "" {
				title = strings.TrimSpace(st.Title)
			}
			out = append(out, effectiveSection{
				CatalogSection: sec,
				StepKind:       "",
				StepParent:     stParent,
				StepAfter:      st.After,
				TitleOverride:  title,
				SourceWfID:     wf.ID,
				OffTools:       off,
				MovedTools:     st.MovedTools,
				OwnTools:       st.OwnTools,
				ChildWfID:      st.WorkflowID,
			})
		}
	}
	wfID := wf.ID
	return out, &wfID
}

func (d *progressBatchData) effectiveSectionsFor(target targetRowInfo) ([]effectiveSection, *string) {
	return d.effectiveSectionsForWorkflow(target.Type, target.WorkflowID)
}

func (d *progressBatchData) childWorkflowLessonCount(childType string, wfID *string) int {
	base := strings.ToLower(strings.TrimSpace(childType))
	if wfID != nil && *wfID != "" {
		if wf, ok := d.workflowsByID[*wfID]; ok && strings.EqualFold(wf.Base, base) {
			if len(wf.Steps) > 0 {
				return len(wf.Steps)
			}
		}
	}
	return len(d.sectionsByWf[base])
}

func (d *progressBatchData) collectWorkflowCategories(base string, wfID *string, depth int, visited map[string]bool, out map[string]bool) {
	if depth > maxWorkflowNestingLevels {
		return
	}
	baseKey := strings.ToLower(strings.TrimSpace(base))
	idStr := ""
	if wfID != nil {
		idStr = strings.TrimSpace(*wfID)
	}
	visitKey := baseKey + ":" + idStr
	if visited[visitKey] {
		return
	}
	nextVisited := make(map[string]bool, len(visited)+1)
	for k, v := range visited {
		nextVisited[k] = v
	}
	nextVisited[visitKey] = true

	secs, _ := d.effectiveSectionsForWorkflow(baseKey, idStr)
	for _, sec := range secs {
		if sec.StepKind == "workflow" && sec.ChildWfID != nil && *sec.ChildWfID != "" {
			d.collectWorkflowCategories(baseKey, sec.ChildWfID, depth+1, nextVisited, out)
			continue
		}
		if sec.StepKind == "" {
			if nestedDef, isNested := LookupNestedSection(baseKey + "/" + sec.ID); isNested {
				d.collectWorkflowCategories(nestedDef.ChildType, sec.ChildWfID, depth+1, nextVisited, out)
				continue
			}
		}
		cat := sec.Category
		if !ValidLessonCategory(cat) {
			cat = DefaultCategoryForBase(baseKey)
		}
		out[cat] = true
		for _, extra := range sec.Also {
			if ValidLessonCategory(extra) {
				out[extra] = true
			}
		}
	}
}

func (d *progressBatchData) childWorkflowCategories(childType string, wfID *string) []string {
	set := map[string]bool{}
	d.collectWorkflowCategories(childType, wfID, 1, map[string]bool{}, set)
	out := make([]string, 0, len(set))
	for _, c := range LessonCategoryOrder {
		if set[c] {
			out = append(out, c)
		}
	}
	if len(out) == 0 {
		return []string{DefaultCategoryForBase(childType)}
	}
	return out
}

func (d *progressBatchData) computeTarget(targetID string, cache map[string]*TargetProgress, visiting map[string]bool) *TargetProgress {
	return d.computeTargetAtDepth(targetID, 1, cache, visiting)
}

func (d *progressBatchData) computeTargetAtDepth(targetID string, depth int, cache map[string]*TargetProgress, visiting map[string]bool) *TargetProgress {
	cacheKey := targetID
	if depth > 1 {
		cacheKey = targetID + "@" + strconv.Itoa(depth) // a deeper start cuts nested workflows off sooner
	}
	if cached, ok := cache[cacheKey]; ok {
		return cached
	}
	target, ok := d.targetsByID[targetID]
	if !ok {
		return nil
	}
	if depth > maxWorkflowNestingLevels || visiting[targetID] {
		return &TargetProgress{TargetID: targetID, Type: target.Type}
	}
	visiting[targetID] = true
	defer delete(visiting, targetID)

	visitedWf := map[string]bool{}
	if target.WorkflowID != "" {
		visitedWf[target.WorkflowID] = true
	}
	outerLeft := d.unfoldLeft
	d.unfoldLeft = maxWorkflowUnfoldedLessons
	defer func() { d.unfoldLeft = outerLeft }()

	sections, activeWfID := d.effectiveSectionsFor(target)
	res := d.evaluateWorkflowOnTarget(target, sections, activeWfID, depth, cache, visiting, visitedWf)
	cache[cacheKey] = res
	return res
}

func (d *progressBatchData) evaluateWorkflowOnTarget(
	target targetRowInfo,
	sections []effectiveSection,
	activeWfID *string,
	depth int,
	cache map[string]*TargetProgress,
	visitingTargets map[string]bool,
	visitedWf map[string]bool,
) *TargetProgress {
	base := strings.ToLower(strings.TrimSpace(target.Type))

	// Map each data key to the sections in THIS workflow that give it, and track moved built-in scan keys.
	givers := map[string][]string{}
	sectionByID := map[string]effectiveSection{}
	movedToSection := map[string]string{}
	for _, sec := range sections {
		sectionByID[sec.ID] = sec
		if sec.Gives != nil && *sec.Gives != "" {
			givers[*sec.Gives] = append(givers[*sec.Gives], sec.ID)
		}
		for _, mk := range sec.MovedTools {
			movedToSection[mk] = sec.ID
		}
	}

	evalMovedBuiltinStep := func(
		cardKey string,
		stepOut *[]StepProgress,
		doneCount *int,
		countedSteps *int,
		allSkipped *bool,
		anyNothing *bool,
		hasRealRun *bool,
	) {
		sd, ok := LookupLessonStep(cardKey)
		if !ok {
			return
		}
		if d.isToolTurnedOff(target.ID, sd.ToolKey) {
			*stepOut = append(*stepOut, StepProgress{
				Key:       sd.Key,
				Type:      sd.Type,
				State:     "skipped",
				TurnedOff: true,
			})
			return
		}
		done, at := d.evaluateStepProof(target.ID, sd)
		if done {
			*hasRealRun = true
			*doneCount++
			*countedSteps++
			*allSkipped = false
			*stepOut = append(*stepOut, StepProgress{Key: sd.Key, Type: sd.Type, State: "done", At: at})
			return
		}
		if mark, ok := d.getMark(target.ID, sd.Key); ok && !sd.Required {
			if mark.State == "skipped" {
				*stepOut = append(*stepOut, StepProgress{Key: sd.Key, Type: sd.Type, State: "skipped"})
				return
			}
			if mark.State == "nothing" {
				*anyNothing = true
				*allSkipped = false
				*stepOut = append(*stepOut, StepProgress{Key: sd.Key, Type: sd.Type, State: "nothing"})
				return
			}
		}
		*countedSteps++
		*allSkipped = false
		*stepOut = append(*stepOut, StepProgress{Key: sd.Key, Type: sd.Type, State: "todo", Required: sd.Required})
	}

	lessons := make([]LessonProgress, len(sections))
	lessonHasRealRun := make([]bool, len(sections))

	// First pass: evaluate each lesson's own steps, manual step, nested targets, or nested workflow.
	for i, sec := range sections {
		title := sec.Title
		if sec.TitleOverride != "" {
			title = sec.TitleOverride
		}

		// Custom step by hand (kind: "manual"): one hand step keyed custom/<wf_id>/<step_id>.
		if sec.StepKind == "manual" {
			stepKey := "custom/" + sec.SourceWfID + "/" + sec.ID
			cat := sec.Category
			if !ValidLessonCategory(cat) {
				cat = DefaultCategoryForBase(base)
			}
			mark, hasMark := d.getMark(target.ID, stepKey)
			switch {
			case hasMark && mark.State == "done":
				at := mark.UpdatedAt
				lessons[i] = LessonProgress{
					Path:       sec.ID,
					Title:      title,
					Category:   cat,
					State:      "done",
					Percent:    100,
					StepsDone:  1,
					StepsTotal: 1,
					Steps:      []StepProgress{{Key: stepKey, Type: "hand", State: "done", At: &at}},
					rawPercent: 100,
				}
				lessonHasRealRun[i] = true
			case hasMark && mark.State == "skipped":
				lessons[i] = LessonProgress{
					Path:       sec.ID,
					Title:      title,
					Category:   cat,
					State:      "skipped",
					Percent:    0,
					StepsDone:  0,
					StepsTotal: 0,
					Steps:      []StepProgress{{Key: stepKey, Type: "hand", State: "skipped"}},
					rawPercent: 0,
				}
			default:
				lessons[i] = LessonProgress{
					Path:       sec.ID,
					Title:      title,
					Category:   cat,
					State:      "open",
					Percent:    0,
					StepsDone:  0,
					StepsTotal: 1,
					Steps:      []StepProgress{{Key: stepKey, Type: "hand", State: "todo"}},
					rawPercent: 0,
				}
			}
			continue
		}

		// Custom step with own tools (kind: "custom"): each tool is a step keyed custom/<wf_id>/<step_id>/<tool_slug>.
		// Also evaluates any built-in scan tools moved into this custom step using their original step keys.
		if sec.StepKind == "custom" {
			stepOut := make([]StepProgress, 0, len(sec.CustomTools)+len(sec.MovedTools))
			doneCount := 0
			countedSteps := 0
			allSkipped := true
			anyNothing := false
			hasRealRun := false

			for _, mk := range sec.MovedTools {
				evalMovedBuiltinStep(mk, &stepOut, &doneCount, &countedSteps, &allSkipped, &anyNothing, &hasRealRun)
			}

			for _, ref := range sec.CustomTools {
				toolRec, ok := d.customToolsByID[ref.ToolID]
				if !ok {
					continue
				}
				stepKey := "custom/" + sec.SourceWfID + "/" + sec.ID + "/" + toolRec.Slug
				if finAt, done := d.customToolDone[target.ID][stepKey]; done {
					at := finAt
					hasRealRun = true
					doneCount++
					countedSteps++
					allSkipped = false
					stepOut = append(stepOut, StepProgress{Key: stepKey, Type: "tool", State: "done", At: &at})
					continue
				}
				if mark, ok := d.getMark(target.ID, stepKey); ok && mark.State == "skipped" {
					stepOut = append(stepOut, StepProgress{Key: stepKey, Type: "tool", State: "skipped"})
					continue
				}
				countedSteps++
				allSkipped = false
				stepOut = append(stepOut, StepProgress{Key: stepKey, Type: "tool", State: "todo"})
			}

			lessonHasRealRun[i] = hasRealRun
			cat := sec.Category
			if !ValidLessonCategory(cat) {
				cat = DefaultCategoryForBase(base)
			}
			lp := LessonProgress{
				Path:       sec.ID,
				Title:      title,
				Category:   cat,
				StepsDone:  doneCount,
				StepsTotal: countedSteps,
				Steps:      stepOut,
			}
			if countedSteps == 0 {
				if len(stepOut) > 0 && allSkipped {
					lp.State = "skipped"
				} else {
					lp.State = "nothing"
				}
				lp.Percent = 0
				lp.rawPercent = 0
			} else {
				raw := float64(doneCount) * 100.0 / float64(countedSteps)
				lp.rawPercent = raw
				lp.Percent = int(math.Round(raw))
				if doneCount == countedSteps {
					lp.State = "done"
					lp.Percent = 100
				} else {
					lp.State = "open"
				}
			}
			lessons[i] = lp
			continue
		}

		// Nested custom workflow on the SAME target (kind: "workflow", over: "lessons").
		if sec.StepKind == "workflow" && sec.ChildWfID != nil && *sec.ChildWfID != "" {
			lessons[i], lessonHasRealRun[i] = d.evaluateNestedCustomWorkflow(
				target, sec, title, depth, cache, visitingTargets, visitedWf,
			)
			continue
		}

		secKey := base + "/" + sec.ID
		if nestedDef, isNested := LookupNestedSection(secKey); isNested {
			lessons[i], lessonHasRealRun[i] = d.evaluateNestedLesson(target, sec, title, nestedDef, depth, cache, visitingTargets)
			continue
		}

		stepDefs := LessonStepsFor(base, sec.ID)
		stepOut := make([]StepProgress, 0, len(stepDefs))
		doneCount := 0
		countedSteps := 0
		allSkipped := true
		anyNothing := false
		hasRealRun := false

		for _, sd := range stepDefs {
			if recvSec, moved := movedToSection[sd.Key]; moved && recvSec != sec.ID {
				// Tool was moved out of this step to another step on the board; skip here to avoid double-counting.
				continue
			}
			turnedOff := d.isToolTurnedOff(target.ID, sd.ToolKey) || (sec.OffTools != nil && sec.OffTools[sd.ToolKey])
			if turnedOff {
				stepOut = append(stepOut, StepProgress{
					Key:       sd.Key,
					Type:      sd.Type,
					State:     "skipped",
					TurnedOff: true,
				})
				continue
			}

			done, at := d.evaluateStepProof(target.ID, sd)
			if done {
				hasRealRun = true
				doneCount++
				countedSteps++
				allSkipped = false
				stepOut = append(stepOut, StepProgress{
					Key:   sd.Key,
					Type:  sd.Type,
					State: "done",
					At:    at,
				})
				continue
			}

			if mark, ok := d.getMark(target.ID, sd.Key); ok && !sd.Required {
				if mark.State == "skipped" {
					stepOut = append(stepOut, StepProgress{
						Key:   sd.Key,
						Type:  sd.Type,
						State: "skipped",
					})
					continue
				}
				if mark.State == "nothing" {
					anyNothing = true
					allSkipped = false
					stepOut = append(stepOut, StepProgress{
						Key:   sd.Key,
						Type:  sd.Type,
						State: "nothing",
					})
					continue
				}
			}

			countedSteps++
			allSkipped = false
			stepOut = append(stepOut, StepProgress{
				Key:      sd.Key,
				Type:     sd.Type,
				State:    "todo",
				Required: sd.Required,
			})
		}

		// Built-in scan tools moved into this built-in step keep their original step key so progress is preserved.
		for _, mk := range sec.MovedTools {
			evalMovedBuiltinStep(mk, &stepOut, &doneCount, &countedSteps, &allSkipped, &anyNothing, &hasRealRun)
		}

		// Own tools attached to a built-in step: step key <base>/<section>/own-<tool_slug>.
		for _, ref := range sec.OwnTools {
			toolRec, ok := d.customToolsByID[ref.ToolID]
			if !ok {
				continue
			}
			stepKey := base + "/" + sec.ID + "/own-" + toolRec.Slug
			if finAt, done := d.customToolDone[target.ID][stepKey]; done {
				at := finAt
				hasRealRun = true
				doneCount++
				countedSteps++
				allSkipped = false
				stepOut = append(stepOut, StepProgress{Key: stepKey, Type: "tool", State: "done", At: &at})
				continue
			}
			if mark, ok := d.getMark(target.ID, stepKey); ok && mark.State == "skipped" {
				stepOut = append(stepOut, StepProgress{Key: stepKey, Type: "tool", State: "skipped"})
				continue
			}
			countedSteps++
			allSkipped = false
			stepOut = append(stepOut, StepProgress{Key: stepKey, Type: "tool", State: "todo"})
		}

		lessonHasRealRun[i] = hasRealRun
		cat := sec.Category
		if !ValidLessonCategory(cat) {
			cat = DefaultCategoryForBase(base)
		}
		lp := LessonProgress{
			Path:       sec.ID,
			Title:      title,
			Category:   cat,
			Also:       slices.Clone(sec.Also),
			StepsDone:  doneCount,
			StepsTotal: countedSteps,
			Steps:      stepOut,
		}
		if countedSteps == 0 {
			if anyNothing && !allSkipped {
				lp.State = "nothing"
			} else {
				lp.State = "skipped"
			}
			lp.Percent = 0
			lp.rawPercent = 0
		} else {
			lp.rawPercent = 100.0 * float64(doneCount) / float64(countedSteps)
			lp.Percent = RoundProgressPercent(lp.rawPercent, doneCount == countedSteps, doneCount == 0)
			if doneCount == countedSteps {
				lp.State = "done"
			} else {
				lp.State = "open"
			}
		}
		lessons[i] = lp
	}

	// Second pass (fixed-point): apply "Nothing to do" for lessons whose `needs` data is absent
	// after every upstream provider lesson in this workflow has finished (done, skipped, or nothing).
	idxByPath := map[string]int{}
	for i, lp := range lessons {
		idxByPath[lp.Path] = i
	}
	isTerminal := func(st string) bool {
		return st == "done" || st == "skipped" || st == "nothing"
	}
	for pass := 0; pass < 6; pass++ {
		changed := false
		for i, sec := range sections {
			if sec.Needs == nil || *sec.Needs == "" {
				continue
			}
			need := *sec.Needs
			hasNeed := d.hasData(target.ID, need)
			if !hasNeed && lessons[i].Nested != nil && lessons[i].Nested.Found > 0 {
				hasNeed = true
			}
			if hasNeed {
				lessons[i].Locked = false
				continue
			}
			// Never override a lesson that already has a real run.
			if lessonHasRealRun[i] {
				continue
			}
			// Gather upstream providers of `need`, excluding any downstream section that depends
			// on what this section itself gives (avoids the wildcard round-3 / js-discovery cycle).
			providers := givers[need]
			upstreamCount := 0
			allUpstreamTerminal := true
			for _, pid := range providers {
				if pid == sec.ID {
					continue
				}
				pSec := sectionByID[pid]
				if sec.Gives != nil && *sec.Gives != "" && pSec.Needs != nil && *pSec.Needs == *sec.Gives {
					continue
				}
				upstreamCount++
				pIdx, ok := idxByPath[pid]
				if !ok || !isTerminal(lessons[pIdx].State) {
					allUpstreamTerminal = false
					break
				}
			}
			if upstreamCount > 0 && allUpstreamTerminal {
				if lessons[i].State != "nothing" && lessons[i].State != "skipped" {
					lessons[i].State = "nothing"
					lessons[i].Percent = 0
					lessons[i].rawPercent = 0
					lessons[i].StepsDone = 0
					lessons[i].StepsTotal = 0
					lessons[i].Locked = false
					for si := range lessons[i].Steps {
						if lessons[i].Steps[si].State == "todo" {
							lessons[i].Steps[si].State = "nothing"
						}
					}
					changed = true
				}
			} else if lessons[i].State == "open" {
				lessons[i].Locked = true
			}
		}
		if !changed {
			break
		}
	}

	// Third pass (board / custom workflow incoming lines): a step is open only when EVERY incoming
	// line (parent + after) is done or skipped (or nothing), unless the step already has a real run.
	if activeWfID != nil {
		for i, sec := range sections {
			if lessonHasRealRun[i] || lessons[i].State != "open" {
				continue
			}
			var incoming []string
			if sec.StepParent != "" {
				if _, ok := idxByPath[sec.StepParent]; ok {
					incoming = append(incoming, sec.StepParent)
				}
			}
			for _, a := range sec.StepAfter {
				if a != "" && a != sec.StepParent {
					if _, ok := idxByPath[a]; ok {
						incoming = append(incoming, a)
					}
				}
			}
			if len(incoming) == 0 {
				continue
			}
			for _, srcID := range incoming {
				srcIdx := idxByPath[srcID]
				st := lessons[srcIdx].State
				if st != "done" && st != "skipped" && st != "nothing" {
					lessons[i].Locked = true
					break
				}
			}
		}
	}

	// Compute overall workflow progress (Rule 7: every counted lesson weighs the same)
	// and per-category progress in the same pass (Section 7).
	var sumRaw float64
	lessonsDone := 0
	lessonsTotal := 0
	hasNewNested := false
	var sumRawWithoutNew float64
	lessonsDoneWithoutNew := 0
	lessonsTotalWithoutNew := 0
	var firstOpenUnlocked *NextLessonRef
	var firstOpenAny *NextLessonRef

	catSum := map[string]float64{}
	catCount := map[string]int{}
	catAllDone := map[string]bool{}
	catNoneDone := map[string]bool{}
	addCat := func(cat string, raw float64, done, none bool) {
		if !ValidLessonCategory(cat) {
			return
		}
		if catCount[cat] == 0 {
			catAllDone[cat] = true
			catNoneDone[cat] = true
		}
		catCount[cat]++
		catSum[cat] += raw
		if !done {
			catAllDone[cat] = false
		}
		if !none {
			catNoneDone[cat] = false
		}
	}

	for _, lp := range lessons {
		if lp.State == "skipped" || lp.State == "nothing" {
			continue
		}
		lessonsTotal++
		sumRaw += lp.rawPercent
		if lp.State == "done" {
			lessonsDone++
		} else if lp.State == "open" {
			ref := &NextLessonRef{Path: lp.Path, Title: lp.Title}
			if firstOpenAny == nil {
				firstOpenAny = ref
			}
			if !lp.Locked && firstOpenUnlocked == nil {
				firstOpenUnlocked = ref
			}
		}
		if len(lp.catContrib) > 0 {
			for c, contrib := range lp.catContrib {
				addCat(c, contrib.raw, contrib.allDone, contrib.noneDone)
			}
		} else if lp.Category != "" {
			addCat(lp.Category, lp.rawPercent, lp.State == "done", lp.rawPercent == 0)
		}
		if lp.hasWithoutNew {
			hasNewNested = true
			if lp.countedWithoutNew {
				lessonsTotalWithoutNew++
				sumRawWithoutNew += lp.rawPercentWithoutNew
				if lp.doneWithoutNew {
					lessonsDoneWithoutNew++
				}
			}
		} else {
			lessonsTotalWithoutNew++
			sumRawWithoutNew += lp.rawPercent
			if lp.State == "done" {
				lessonsDoneWithoutNew++
			}
		}
	}

	var rawTotal float64
	allDone := false
	noneDone := true
	if lessonsTotal > 0 {
		rawTotal = sumRaw / float64(lessonsTotal)
		allDone = lessonsDone == lessonsTotal
		noneDone = sumRaw == 0
	}
	nextLesson := firstOpenUnlocked
	if nextLesson == nil {
		nextLesson = firstOpenAny
	}

	var pctWithoutNew *int
	if hasNewNested && lessonsTotalWithoutNew > 0 {
		rawWN := sumRawWithoutNew / float64(lessonsTotalWithoutNew)
		v := RoundProgressPercent(rawWN, lessonsDoneWithoutNew == lessonsTotalWithoutNew, sumRawWithoutNew == 0)
		pctWithoutNew = &v
	}

	categories := make([]CategoryProgress, 0, len(LessonCategoryOrder))
	catRaw := make(map[string]float64, len(catCount))
	for _, c := range LessonCategoryOrder {
		if catCount[c] <= 0 {
			continue
		}
		raw := catSum[c] / float64(catCount[c])
		catRaw[c] = raw
		categories = append(categories, CategoryProgress{
			Key:     c,
			Percent: RoundProgressPercent(raw, catAllDone[c], catNoneDone[c]),
		})
	}

	res := &TargetProgress{
		TargetID:          target.ID,
		Type:              target.Type,
		WorkflowID:        activeWfID,
		Percent:           RoundProgressPercent(rawTotal, allDone, noneDone),
		PercentWithoutNew: pctWithoutNew,
		Changes:           d.assets.TargetChanges(target.ID, target.Type),
		Categories:        categories,
		LessonsDone:       lessonsDone,
		LessonsTotal:      lessonsTotal,
		NextLesson:        nextLesson,
		Lessons:           lessons,
		rawPercent:        rawTotal,
		allDone:           allDone,
		noneDone:          noneDone,
		catRaw:            catRaw,
		catAllDone:        catAllDone,
		catNoneDone:       catNoneDone,
		catCount:          catCount,
	}
	return res
}

func (d *progressBatchData) evaluateNestedCustomWorkflow(
	target targetRowInfo,
	sec effectiveSection,
	title string,
	depth int,
	cache map[string]*TargetProgress,
	visitingTargets map[string]bool,
	visitedWf map[string]bool,
) (LessonProgress, bool) {
	refID := strings.TrimSpace(*sec.ChildWfID)
	nested := &NestedProgress{
		Over:       "lessons",
		WorkflowID: sec.ChildWfID,
	}
	lp := LessonProgress{
		Path:   sec.ID,
		Title:  title,
		State:  "open",
		Nested: nested,
	}

	// Never trust saved data: stop strictly at level 5 or on any repeat.
	if depth >= maxWorkflowNestingLevels || visitedWf[refID] {
		return lp, false
	}
	childSections, childWfID := d.effectiveSectionsForWorkflow(target.Type, refID)
	if childWfID == nil || len(childSections) > d.unfoldLeft {
		return lp, false
	}
	d.unfoldLeft -= len(childSections)

	nextVisited := make(map[string]bool, len(visitedWf)+1)
	for k, v := range visitedWf {
		nextVisited[k] = v
	}
	nextVisited[refID] = true

	sub := d.evaluateWorkflowOnTarget(target, childSections, childWfID, depth+1, cache, visitingTargets, nextVisited)
	nested.Found = sub.LessonsTotal
	nested.Finished = sub.LessonsDone
	nested.LessonsEach = sub.LessonsTotal
	nested.Lessons = sub.Lessons
	if len(sub.Lessons) <= 40 {
		percents := make([]int, 0, len(sub.Lessons))
		for _, sl := range sub.Lessons {
			if sl.State == "skipped" || sl.State == "nothing" {
				continue
			}
			percents = append(percents, sl.Percent)
		}
		nested.Percents = percents
	}

	// Derive this nested workflow step's categories from the lessons inside it.
	innerCats := make([]string, 0, len(LessonCategoryOrder))
	catContrib := map[string]lessonCatContribution{}
	for _, c := range LessonCategoryOrder {
		if sub.catCount[c] > 0 {
			innerCats = append(innerCats, c)
			catContrib[c] = lessonCatContribution{
				raw:      sub.catRaw[c],
				allDone:  sub.catAllDone[c],
				noneDone: sub.catNoneDone[c],
			}
		}
	}
	if len(innerCats) == 0 {
		innerCats = d.childWorkflowCategories(target.Type, childWfID)
	}
	lp.Category = innerCats[0]
	if len(innerCats) > 1 {
		lp.Also = innerCats[1:]
	}
	lp.catContrib = catContrib

	hasRealProgress := sub.rawPercent > 0 || sub.LessonsDone > 0
	stepKey := "custom/" + sec.SourceWfID + "/" + sec.ID
	if m, ok := d.getMark(target.ID, stepKey); ok && m.State == "skipped" && !hasRealProgress {
		lp.State = "skipped"
		lp.Percent = 0
		lp.rawPercent = 0
		return lp, false
	}

	if sub.LessonsTotal == 0 {
		lp.State = "skipped"
		lp.Percent = 0
		lp.rawPercent = 0
		return lp, false
	}

	lp.rawPercent = sub.rawPercent
	lp.Percent = sub.Percent
	lp.StepsDone = sub.LessonsDone
	lp.StepsTotal = sub.LessonsTotal
	if sub.allDone {
		lp.State = "done"
	} else {
		lp.State = "open"
	}
	return lp, hasRealProgress
}

func childHistoryKindForType(childType string) string {
	if strings.EqualFold(childType, "Wildcard") {
		return AssetKindRootDomains
	}
	return AssetKindWebServers
}

func childHistoryKeyForType(childType, itemKey string) string {
	if strings.EqualFold(childType, "Wildcard") {
		return strings.TrimPrefix(strings.ToLower(strings.TrimSpace(itemKey)), "*.")
	}
	return itemKey
}

func (d *progressBatchData) evaluateNestedLesson(
	parent targetRowInfo,
	sec effectiveSection,
	title string,
	nestedDef LessonNestedDef,
	depth int,
	cache map[string]*TargetProgress,
	visiting map[string]bool,
) (LessonProgress, bool) {
	children := d.resolveChildrenForParent(parent, nestedDef.ChildType)
	lessonsEach := d.childWorkflowLessonCount(nestedDef.ChildType, sec.ChildWfID)
	defaultChildCats := d.childWorkflowCategories(nestedDef.ChildType, sec.ChildWfID)

	histKind := childHistoryKindForType(nestedDef.ChildType)
	found := 0
	finished := 0
	leftOut := 0
	goneCount := 0
	newOpenCount := 0
	counted := 0
	countedWN := 0
	finishedWN := 0
	var sumRaw float64
	var sumRawWN float64
	hasRealProgress := false
	percents := make([]int, 0, min(len(children), 40))

	childCatSum := map[string]float64{}
	childCatCount := map[string]int{}
	childCatAllDone := map[string]bool{}
	childCatNoneDone := map[string]bool{}
	addChildCat := func(c string, raw float64, done, none bool) {
		if !ValidLessonCategory(c) {
			return
		}
		if childCatCount[c] == 0 {
			childCatAllDone[c] = true
			childCatNoneDone[c] = true
		}
		childCatCount[c]++
		childCatSum[c] += raw
		if !done {
			childCatAllDone[c] = false
		}
		if !none {
			childCatNoneDone[c] = false
		}
	}

	for _, ch := range children {
		hist := d.assets.ItemSummary(parent.ID, histKind, childHistoryKeyForType(nestedDef.ChildType, ch.ItemKey))
		// Section 5: a linked target whose last stay in history ended and that is no longer a
		// candidate is gone. It stays openable with its notes/results, but does not count in
		// found, finished, percent, or percents. A target never seen in history (added by hand)
		// keeps counting.
		if !ch.InCandidates && hist != nil && (hist.Gone || hist.Removed) {
			goneCount++
			continue
		}
		found++
		if d.isItemLeftOut(parent.ID, nestedDef.StepKey, ch.ItemKey) {
			leftOut++
			continue
		}
		counted++
		var childRaw float64
		childPct := 0
		childDone := false
		var cp *TargetProgress
		if ch.TargetID != "" && depth < maxWorkflowNestingLevels {
			cp = d.computeTargetAtDepth(ch.TargetID, depth+1, cache, visiting)
			if cp != nil {
				childRaw = cp.rawPercent
				childPct = cp.Percent
				childDone = cp.allDone && cp.LessonsTotal > 0
				if childRaw > 0 {
					hasRealProgress = true
				}
			}
		}
		if cp != nil {
			for _, c := range LessonCategoryOrder {
				if cp.catCount[c] > 0 {
					addChildCat(c, cp.catRaw[c], cp.catAllDone[c], cp.catNoneDone[c])
				}
			}
		} else {
			for _, c := range defaultChildCats {
				addChildCat(c, 0, false, true)
			}
		}
		isNewOpen := hist != nil && (hist.Tag == "new" || hist.Tag == "back") && !childDone
		if isNewOpen {
			newOpenCount++
		} else {
			countedWN++
			if childDone {
				finishedWN++
				sumRawWN += 100.0
			} else {
				sumRawWN += childRaw
			}
		}
		if childDone {
			finished++
			sumRaw += 100.0
		} else {
			sumRaw += childRaw
		}
		percents = append(percents, childPct)
	}

	// Sort percents descending so segmented bar shows finished/started targets on the left.
	sort.Slice(percents, func(i, j int) bool { return percents[i] > percents[j] })
	if len(percents) > 40 {
		percents = nil
	}

	nested := &NestedProgress{
		Over:        "targets",
		ChildType:   nestedDef.ChildType,
		LessonsEach: lessonsEach,
		Found:       found,
		Finished:    finished,
		LeftOut:     leftOut,
		New:         newOpenCount,
		Gone:        goneCount,
		WorkflowID:  sec.ChildWfID,
		Percents:    percents,
	}

	cat := sec.Category
	if !ValidLessonCategory(cat) {
		cat = DefaultCategoryForBase(parent.Type)
	}
	lp := LessonProgress{
		Path:     sec.ID,
		Title:    title,
		Category: cat,
		Also:     slices.Clone(sec.Also),
		Nested:   nested,
	}

	// Whole-lesson skip mark (when user explicitly skipped the nested workflow lesson).
	if m, ok := d.getMark(parent.ID, nestedDef.StepKey); ok && m.State == "skipped" && !hasRealProgress {
		lp.State = "skipped"
		lp.Percent = 0
		lp.rawPercent = 0
		return lp, false
	}

	if counted == 0 {
		if leftOut > 0 || goneCount > 0 {
			lp.State = "skipped"
		} else {
			lp.State = "open"
			lp.catContrib = make(map[string]lessonCatContribution, len(defaultChildCats))
			for _, c := range defaultChildCats {
				lp.catContrib[c] = lessonCatContribution{raw: 0, allDone: false, noneDone: true}
			}
		}
		lp.Percent = 0
		lp.rawPercent = 0
		return lp, hasRealProgress
	}

	lp.catContrib = make(map[string]lessonCatContribution, len(childCatCount))
	for _, c := range LessonCategoryOrder {
		if cnt := childCatCount[c]; cnt > 0 {
			lp.catContrib[c] = lessonCatContribution{
				raw:      childCatSum[c] / float64(cnt),
				allDone:  childCatAllDone[c],
				noneDone: childCatNoneDone[c],
			}
		}
	}

	avg := sumRaw / float64(counted)
	allDone := finished == counted
	noneDone := sumRaw == 0
	lp.rawPercent = avg
	lp.Percent = RoundProgressPercent(avg, allDone, noneDone)
	if allDone {
		lp.State = "done"
	} else {
		lp.State = "open"
	}
	if newOpenCount > 0 {
		lp.hasWithoutNew = true
		if countedWN > 0 {
			lp.countedWithoutNew = true
			lp.rawPercentWithoutNew = sumRawWN / float64(countedWN)
			lp.doneWithoutNew = finishedWN == countedWN
		}
	}
	return lp, hasRealProgress
}

// ComputeTargetProgress computes the full authoritative progress tree for one target.
func ComputeTargetProgress(ctx context.Context, targetID string, user *AuthUser) (*TargetProgress, error) {
	d, err := loadProgressBatch(ctx, []string{targetID}, user)
	if err != nil {
		return nil, err
	}
	cache := map[string]*TargetProgress{}
	res := d.computeTarget(targetID, cache, map[string]bool{})
	if res == nil {
		return nil, pgx.ErrNoRows
	}
	return res, nil
}

// ComputeChildProgressSummaries computes per-child progress fields (percent, lessons_done,
// lessons_total, next_lesson, left_out) for GET /scopetarget/{id}/children using the same
// batched server progress calculation.
func ComputeChildProgressSummaries(
	ctx context.Context,
	parentID, parentType, childType string,
	items []scopeTargetChildItem,
	user *AuthUser,
) (map[string]ChildProgressSummary, error) {
	d, err := loadProgressBatch(ctx, []string{parentID}, user)
	if err != nil {
		return nil, err
	}
	stepKey := strings.ToLower(strings.TrimSpace(parentType)) + "/" + strings.ToLower(strings.TrimSpace(childType)) + "-workflow"
	cache := map[string]*TargetProgress{}
	out := make(map[string]ChildProgressSummary, len(items))

	defaultLessonsTotal := len(d.sectionsByWf[strings.ToLower(strings.TrimSpace(childType))])
	histKind := childHistoryKindForType(childType)
	candSet := map[string]bool{}
	for _, norm := range d.candidatesByParent[parentID+"|"+childType] {
		if mk := d.itemKey(parentID, childType, norm); mk != "" {
			candSet[mk] = true
		}
	}

	for _, it := range items {
		mk := d.itemKey(parentID, childType, it.Name)
		leftOut := d.isItemLeftOut(parentID, stepKey, mk)
		summary := ChildProgressSummary{
			LessonsTotal: defaultLessonsTotal,
			LeftOut:      leftOut,
		}
		if hist := d.assets.ItemSummary(parentID, histKind, childHistoryKeyForType(childType, mk)); hist != nil {
			summary.FirstFound = hist.FirstFound
			summary.LastFound = hist.LastFound
			summary.RemovedAt = hist.RemovedAt
			summary.GoneSince = hist.GoneSince
			if !candSet[mk] && (hist.Gone || hist.Removed) {
				summary.Gone = true
				summary.Tag = "gone"
			} else if hist.Tag != "gone" {
				summary.Tag = hist.Tag
			}
		}
		if it.TargetID != nil && *it.TargetID != "" {
			if cp := d.computeTarget(*it.TargetID, cache, map[string]bool{}); cp != nil {
				summary.Percent = cp.Percent
				summary.LessonsDone = cp.LessonsDone
				summary.LessonsTotal = cp.LessonsTotal
				summary.NextLesson = cp.NextLesson
			}
		}
		out[it.Name] = summary
	}
	return out, nil
}

// RecordServerStepDone writes a server-originated "done" mark (used by consolidate handlers so
// zero-result consolidations still mark their step complete).
func RecordServerStepDone(ctx context.Context, scopeTargetID, stepKey string) {
	if dbPool == nil {
		return
	}
	if _, err := uuid.Parse(strings.TrimSpace(scopeTargetID)); err != nil {
		return
	}
	if ctx == nil {
		ctx = context.Background()
	}
	_, err := dbPool.Exec(ctx, `
		INSERT INTO workflow_step_marks (scope_target_id, step_key, item_hash, item, state, set_by, updated_at)
		VALUES ($1::uuid, $2, '', '', 'done', NULL, NOW())
		ON CONFLICT (scope_target_id, step_key, item_hash)
		DO UPDATE SET state = 'done', updated_at = NOW()`,
		strings.TrimSpace(scopeTargetID), strings.TrimSpace(stepKey))
	if err != nil {
		log.Printf("[PROGRESS] record server step done (%s, %s): %v", scopeTargetID, stepKey, err)
	}
}

// HandleGetScopeTargetProgress answers GET /scopetarget/{id}/progress.
func HandleGetScopeTargetProgress(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	targetID := strings.TrimSpace(mux.Vars(r)["id"])
	if _, err := uuid.Parse(targetID); err != nil {
		WriteError(w, http.StatusBadRequest, "invalid_scope_target_id", "scope_target_id must be a valid UUID")
		return
	}

	progress, err := ComputeTargetProgress(ctx, targetID, AuthUserFromContext(ctx))
	if errors.Is(err, pgx.ErrNoRows) {
		WriteError(w, http.StatusNotFound, "not_found", "Scope target not found")
		return
	}
	if err != nil {
		log.Printf("[PROGRESS] compute target %s: %v", targetID, err)
		WriteError(w, http.StatusInternalServerError, "progress_error", "Failed computing target progress")
		return
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(progress)
}

// HandleGetScopeTargetPercentages answers GET /scope-target-percentages with the percentage of every
// target the user can open, so the target list can show them all with one request.
func HandleGetScopeTargetPercentages(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	rows, err := dbPool.Query(ctx, `SELECT id::text FROM scope_targets`)
	if err != nil {
		log.Printf("[PROGRESS] list targets: %v", err)
		WriteError(w, http.StatusInternalServerError, "db_error", "Failed loading scope targets")
		return
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		log.Printf("[PROGRESS] list targets: %v", err)
		WriteError(w, http.StatusInternalServerError, "db_error", "Failed loading scope targets")
		return
	}
	// The batch leaves out every target this user can't open.
	d, err := loadProgressBatch(ctx, ids, AuthUserFromContext(ctx))
	if err != nil {
		log.Printf("[PROGRESS] compute percentages: %v", err)
		WriteError(w, http.StatusInternalServerError, "progress_error", "Failed computing target progress")
		return
	}
	cache := map[string]*TargetProgress{}
	percent := make(map[string]int, len(ids))
	for _, id := range ids {
		if tp := d.computeTarget(id, cache, map[string]bool{}); tp != nil {
			percent[id] = tp.Percent
		}
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"percent": percent})
}

type putProgressMarkRequest struct {
	Step  string `json:"step"`
	Item  string `json:"item"`
	State string `json:"state"`
}

// HandlePutScopeTargetProgressMark answers PUT /scopetarget/{id}/progress/marks.
func HandlePutScopeTargetProgressMark(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	targetID := strings.TrimSpace(mux.Vars(r)["id"])
	if _, err := uuid.Parse(targetID); err != nil {
		WriteError(w, http.StatusBadRequest, "invalid_scope_target_id", "scope_target_id must be a valid UUID")
		return
	}

	var req putProgressMarkRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16*1024)).Decode(&req); err != nil {
		WriteError(w, http.StatusBadRequest, "invalid_body", "Request body must be valid JSON")
		return
	}

	stepKey := strings.TrimSpace(req.Step)
	rawItem := strings.TrimSpace(req.Item)
	state := strings.TrimSpace(req.State)

	if stepKey == "" || len(stepKey) > 160 {
		WriteError(w, http.StatusBadRequest, "invalid_step", "A valid step key is required")
		return
	}
	if state != "" && state != "done" && state != "skipped" {
		WriteError(w, http.StatusBadRequest, "invalid_state", "state must be 'done', 'skipped', or empty")
		return
	}

	var targetType string
	err := dbPool.QueryRow(ctx, `SELECT type FROM scope_targets WHERE id = $1::uuid`, targetID).Scan(&targetType)
	if errors.Is(err, pgx.ErrNoRows) {
		WriteError(w, http.StatusNotFound, "not_found", "Scope target not found")
		return
	}
	if err != nil {
		WriteError(w, http.StatusInternalServerError, "db_error", "Failed loading scope target")
		return
	}
	targetBase := strings.ToLower(strings.TrimSpace(targetType))

	normItem := ""
	if nestedDef, isNested := LookupNestedSection(stepKey); isNested {
		if nestedDef.Workflow != targetBase {
			WriteError(w, http.StatusBadRequest, "step_target_mismatch", "Step key does not belong to this target workflow")
			return
		}
		if state == "done" {
			WriteError(w, http.StatusBadRequest, "cannot_mark_done", "Nested workflows cannot be marked done by hand")
			return
		}
		if rawItem != "" {
			normItem = NormalizeNestedItemKey(nestedDef.ChildType, rawItem)
			if normItem == "" || len(normItem) > 2048 {
				WriteError(w, http.StatusBadRequest, "invalid_item", "Item must be between 1 and 2048 characters")
				return
			}
		}
	} else if stepDef, ok := LookupLessonStep(stepKey); ok {
		if stepDef.Workflow != targetBase {
			WriteError(w, http.StatusBadRequest, "step_target_mismatch", "Step key does not belong to this target workflow")
			return
		}
		if rawItem != "" {
			WriteError(w, http.StatusBadRequest, "unexpected_item", "item is only allowed on nested workflow steps")
			return
		}
		if state == "done" && !stepDef.AllowsUserDone {
			WriteError(w, http.StatusBadRequest, "cannot_mark_done", "Tool steps are finished by running the tool, not by marking done")
			return
		}
		if state == "skipped" && stepDef.Required {
			WriteError(w, http.StatusBadRequest, "cannot_skip", "This step can't be skipped: everything after it works on its result")
			return
		}
	} else if strings.HasPrefix(stepKey, "custom/") {
		if rawItem != "" {
			WriteError(w, http.StatusBadRequest, "unexpected_item", "item is only allowed on nested workflow target steps")
			return
		}
		parts := strings.Split(stepKey, "/")
		if (len(parts) != 3 && len(parts) != 4) || parts[1] == "" || parts[2] == "" {
			WriteError(w, http.StatusBadRequest, "unknown_step", "Invalid custom step key")
			return
		}
		wfID, stepID := parts[1], parts[2]
		if _, uerr := uuid.Parse(wfID); uerr != nil {
			WriteError(w, http.StatusBadRequest, "unknown_step", "Invalid workflow ID in custom step key")
			return
		}
		var wfBase string
		var stepsRaw []byte
		if qerr := dbPool.QueryRow(ctx, `SELECT base, steps FROM custom_workflows WHERE id = $1::uuid`, wfID).Scan(&wfBase, &stepsRaw); qerr != nil {
			WriteError(w, http.StatusBadRequest, "unknown_step", "Custom workflow not found")
			return
		}
		if !strings.EqualFold(wfBase, targetBase) {
			WriteError(w, http.StatusBadRequest, "step_target_mismatch", "Custom step key does not belong to this target workflow")
			return
		}
		var wfSteps []CustomWorkflowStep
		_ = json.Unmarshal(stepsRaw, &wfSteps)
		var matched *CustomWorkflowStep
		for i := range wfSteps {
			if wfSteps[i].ID == stepID {
				matched = &wfSteps[i]
				break
			}
		}
		if matched == nil {
			WriteError(w, http.StatusBadRequest, "unknown_step", "Unknown custom step key")
			return
		}
		kind := strings.ToLower(strings.TrimSpace(matched.Kind))
		if len(parts) == 4 {
			if kind != "custom" || parts[3] == "" {
				WriteError(w, http.StatusBadRequest, "unknown_step", "Custom tool step key must refer to a custom step")
				return
			}
			if state == "done" {
				WriteError(w, http.StatusBadRequest, "cannot_mark_done", "Tool steps are finished by running the tool, not by marking done")
				return
			}
		} else if kind == "workflow" {
			if state == "done" {
				WriteError(w, http.StatusBadRequest, "cannot_mark_done", "Nested workflows cannot be marked done by hand")
				return
			}
		} else if kind != "manual" {
			WriteError(w, http.StatusBadRequest, "unknown_step", "Custom step key must refer to a manual or nested workflow step")
			return
		}
	} else if parts := strings.Split(stepKey, "/"); len(parts) == 3 && strings.HasPrefix(parts[2], "own-") {
		if rawItem != "" {
			WriteError(w, http.StatusBadRequest, "unexpected_item", "item is only allowed on nested workflow target steps")
			return
		}
		if !strings.EqualFold(parts[0], targetBase) || len(parts[2]) <= 4 {
			WriteError(w, http.StatusBadRequest, "step_target_mismatch", "Step key does not belong to this target workflow")
			return
		}
		if state == "done" {
			WriteError(w, http.StatusBadRequest, "cannot_mark_done", "Tool steps are finished by running the tool, not by marking done")
			return
		}
	} else {
		WriteError(w, http.StatusBadRequest, "unknown_step", "Unknown step key")
		return
	}

	itemHash := MarkItemHash(normItem)
	if state == "" {
		_, err = dbPool.Exec(ctx, `
			DELETE FROM workflow_step_marks
			 WHERE scope_target_id = $1::uuid AND step_key = $2 AND item_hash = $3 AND state <> 'nothing'`,
			targetID, stepKey, itemHash)
	} else {
		var setBy any
		if user := AuthUserFromContext(ctx); user != nil {
			if _, uerr := uuid.Parse(strings.TrimSpace(user.ID)); uerr == nil {
				setBy = strings.TrimSpace(user.ID)
			}
		}
		_, err = dbPool.Exec(ctx, `
			INSERT INTO workflow_step_marks (scope_target_id, step_key, item_hash, item, state, set_by, updated_at)
			VALUES ($1::uuid, $2, $3, $4, $5, $6, NOW())
			ON CONFLICT (scope_target_id, step_key, item_hash)
			DO UPDATE SET item = EXCLUDED.item, state = EXCLUDED.state, set_by = EXCLUDED.set_by, updated_at = NOW()`,
			targetID, stepKey, itemHash, normItem, state, setBy)
	}
	if err != nil {
		log.Printf("[PROGRESS] write mark (%s, %s, %q -> %q): %v", targetID, stepKey, normItem, state, err)
		WriteError(w, http.StatusInternalServerError, "db_error", "Failed saving progress mark")
		return
	}

	progress, err := ComputeTargetProgress(ctx, targetID, AuthUserFromContext(ctx))
	if err != nil {
		log.Printf("[PROGRESS] recompute target %s after mark: %v", targetID, err)
		WriteError(w, http.StatusInternalServerError, "progress_error", "Failed computing updated progress")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(progress)
}
