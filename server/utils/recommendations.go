package utils

import (
	"context"
	"encoding/json"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/gorilla/mux"
	"github.com/jackc/pgx/v5"
)

// RecommendationItem is one entry in GET /scopetarget/{id}/recommendations.
// The server picks what applies and sends facts; the client formats the copy.
type RecommendationItem struct {
	Kind       string                 `json:"kind"`
	TargetID   string                 `json:"target_id"`
	TargetType string                 `json:"target_type"`
	TargetName string                 `json:"target_name"`
	Section    string                 `json:"section"`
	Category   string                 `json:"category"`
	DoneToday  bool                   `json:"done_today"`
	Facts      map[string]interface{} `json:"facts"`
}

type recommendationsResponse struct {
	Items []RecommendationItem `json:"items"`
}

// HandleGetScopeTargetRecommendations serves GET /scopetarget/{id}/recommendations.
// Called only when the overview of a target at 100% is open.
func HandleGetScopeTargetRecommendations(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	targetID := strings.TrimSpace(mux.Vars(r)["id"])
	if _, err := uuid.Parse(targetID); err != nil {
		http.Error(w, "Invalid scope target ID", http.StatusBadRequest)
		return
	}

	items, err := ComputeTargetRecommendations(ctx, targetID, AuthUserFromContext(ctx), time.Now().UTC())
	if err != nil {
		if err == pgx.ErrNoRows {
			http.Error(w, "Scope target not found", http.StatusNotFound)
			return
		}
		http.Error(w, "Failed to compute recommendations", http.StatusInternalServerError)
		return
	}
	if items == nil {
		items = []RecommendationItem{}
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(recommendationsResponse{Items: items})
}

// ComputeTargetRecommendations evaluates the section 8 rules for one target and returns up to 3 items.
func ComputeTargetRecommendations(ctx context.Context, targetID string, user *AuthUser, now time.Time) ([]RecommendationItem, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}

	var target targetRowInfo
	err := dbPool.QueryRow(ctx, `
		SELECT id::text, type, scope_target, COALESCE(parent_id::text, ''), COALESCE(workflow_id::text, '')
		  FROM scope_targets
		 WHERE id = $1::uuid`, targetID).Scan(&target.ID, &target.Type, &target.ScopeTarget, &target.ParentID, &target.WorkflowID)
	if err != nil {
		return nil, err
	}

	// Check parent visibility strictly: if the user may not see the parent, treat it as no parent
	// and never name or query it anywhere.
	var parent *targetRowInfo
	if target.ParentID != "" {
		allowed := true
		if user != nil && !user.IsAdmin() {
			var aerr error
			allowed, _, _, aerr = CanAccessScopeTarget(ctx, user, target.ParentID, false)
			if aerr != nil {
				return nil, aerr
			}
		}
		if allowed {
			var p targetRowInfo
			perr := dbPool.QueryRow(ctx, `
				SELECT id::text, type, scope_target, COALESCE(parent_id::text, ''), COALESCE(workflow_id::text, '')
				  FROM scope_targets
				 WHERE id = $1::uuid`, target.ParentID).Scan(&p.ID, &p.Type, &p.ScopeTarget, &p.ParentID, &p.WorkflowID)
			if perr == nil {
				parent = &p
			}
		}
	}

	rootIDs := []string{target.ID}
	if parent != nil {
		rootIDs = append(rootIDs, parent.ID)
	}
	batch, err := loadProgressBatch(ctx, rootIDs, user)
	if err != nil {
		return nil, err
	}
	cache := map[string]*TargetProgress{}
	targetProg := batch.computeTarget(target.ID, cache, map[string]bool{})
	if targetProg == nil {
		return nil, pgx.ErrNoRows
	}
	var parentProg *TargetProgress
	if parent != nil {
		parentProg = batch.computeTarget(parent.ID, cache, map[string]bool{})
	}

	var candidates []RecommendationItem
	switch strings.ToLower(strings.TrimSpace(target.Type)) {
	case "company":
		candidates, err = computeCompanyRecommendations(ctx, batch, target, targetProg, now)
	case "wildcard":
		candidates, err = computeWildcardRecommendations(ctx, batch, target, targetProg, parent, parentProg, now)
	case "url":
		candidates, err = computeURLRecommendations(ctx, batch, target, targetProg, parent, parentProg, now)
	default:
		candidates = []RecommendationItem{}
	}
	if err != nil {
		return nil, err
	}

	// Deduplicate: at most one recommendation per (target_id, section) lesson (or per add_parent).
	deduped := make([]RecommendationItem, 0, len(candidates))
	seenLesson := map[string]bool{}
	for _, it := range candidates {
		key := it.TargetID + "|" + it.Section
		if it.Kind == "add_parent" {
			key = "add_parent"
		}
		if seenLesson[key] {
			continue
		}
		seenLesson[key] = true
		deduped = append(deduped, it)
	}

	// Move lessons that ran in the last 24 hours (done_today: true) to the end, preserving relative order.
	fresh := make([]RecommendationItem, 0, len(deduped))
	today := make([]RecommendationItem, 0, len(deduped))
	for _, it := range deduped {
		if it.DoneToday {
			today = append(today, it)
		} else {
			fresh = append(fresh, it)
		}
	}
	ordered := append(fresh, today...)
	if len(ordered) > 3 {
		ordered = ordered[:3]
	}
	return ordered, nil
}

// findLessonProgressInWorkflow locates a built-in section inside a TargetProgress tree
// (including lessons nested inside custom kind:"workflow" steps), returning the lesson
// and its full hash path (e.g. "brute-force" or "nested-step/brute-force").
func findLessonProgressInWorkflow(prog *TargetProgress, sectionID string) (*LessonProgress, string) {
	if prog == nil || sectionID == "" {
		return nil, ""
	}
	return findLessonProgressInList(prog.Lessons, sectionID, "")
}

func findLessonProgressInList(lessons []LessonProgress, sectionID, prefix string) (*LessonProgress, string) {
	for i := range lessons {
		lp := &lessons[i]
		fullPath := lp.Path
		if prefix != "" {
			fullPath = prefix + "/" + lp.Path
		}
		if lp.Path == sectionID {
			return lp, fullPath
		}
		if lp.Nested != nil && lp.Nested.Over == "lessons" && len(lp.Nested.Lessons) > 0 {
			if found, path := findLessonProgressInList(lp.Nested.Lessons, sectionID, fullPath); found != nil {
				return found, path
			}
		}
	}
	return nil, ""
}

func latestLessonStepAt(lp *LessonProgress) *time.Time {
	if lp == nil {
		return nil
	}
	var best *time.Time
	for _, st := range lp.Steps {
		if st.State == "done" && st.At != nil && !st.At.IsZero() {
			t := st.At.UTC()
			if best == nil || t.After(*best) {
				cp := t
				best = &cp
			}
		}
	}
	return best
}

func isWithin24Hours(ts *time.Time, now time.Time) bool {
	if ts == nil || ts.IsZero() {
		return false
	}
	return now.Sub(ts.UTC()) < assetCompareWindow
}

func skippedStepKeys(lp *LessonProgress) []string {
	if lp == nil {
		return nil
	}
	var out []string
	for _, st := range lp.Steps {
		if st.State == "skipped" {
			out = append(out, st.Key)
		}
	}
	return out
}

func newestSnapshotTakenAt(ctx context.Context, scopeTargetID, kind string) (*time.Time, error) {
	var ts time.Time
	err := dbPool.QueryRow(ctx, `
		SELECT taken_at
		  FROM asset_snapshots
		 WHERE scope_target_id = $1::uuid AND kind = $2
		 ORDER BY number DESC
		 LIMIT 1`, scopeTargetID, kind).Scan(&ts)
	if err == pgx.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	u := ts.UTC()
	return &u, nil
}

// countBehindItems returns items that are active now, whose stay began after runAt, and not with snapshot 1.
// When excludeOnlySources is non-empty, items whose found_by consists solely of those sources are excluded.
func countBehindItems(
	ctx context.Context,
	scopeTargetID, kind string,
	runAt time.Time,
	excludeOnlySources map[string]bool,
) (int, []string, error) {
	if runAt.IsZero() {
		return 0, nil, nil
	}
	rows, err := dbPool.Query(ctx, `
		SELECT h.item, h.found_by
		  FROM asset_history h
		  JOIN asset_snapshots s
		    ON s.scope_target_id = h.scope_target_id
		   AND s.kind = h.kind
		   AND s.number = h.from_number
		 WHERE h.scope_target_id = $1::uuid
		   AND h.kind = $2
		   AND h.to_number IS NULL
		   AND h.from_number > 1
		   AND s.taken_at > $3`,
		scopeTargetID, kind, runAt.UTC())
	if err != nil {
		return 0, nil, err
	}
	defer rows.Close()

	count := 0
	srcSet := map[string]bool{}
	for rows.Next() {
		var item string
		var foundBy []string
		if serr := rows.Scan(&item, &foundBy); serr != nil {
			return 0, nil, serr
		}
		if len(excludeOnlySources) > 0 && len(foundBy) > 0 {
			allExcluded := true
			for _, src := range foundBy {
				if !excludeOnlySources[strings.ToLower(strings.TrimSpace(src))] {
					allExcluded = false
					srcSet[strings.ToLower(strings.TrimSpace(src))] = true
				}
			}
			if allExcluded {
				continue
			}
		} else {
			for _, src := range foundBy {
				if s := strings.ToLower(strings.TrimSpace(src)); s != "" {
					srcSet[s] = true
				}
			}
		}
		count++
	}
	if err := rows.Err(); err != nil {
		return 0, nil, err
	}
	sources := make([]string, 0, len(srcSet))
	for s := range srcSet {
		sources = append(sources, s)
	}
	sort.Strings(sources)
	return count, sources, nil
}

func countUnmergedCompanyRootDomains(ctx context.Context, targetID string) (int, error) {
	curSources, latestToolAt, _, err := CollectCompanyRootDomainsWithSources(ctx, dbPool, targetID)
	if err != nil {
		return 0, err
	}
	if latestToolAt.IsZero() || len(curSources) == 0 {
		return 0, nil
	}
	snapAt, err := newestSnapshotTakenAt(ctx, targetID, AssetKindRootDomains)
	if err != nil {
		return 0, err
	}
	if snapAt != nil && !latestToolAt.UTC().After(snapAt.UTC()) {
		return 0, nil
	}

	existing := map[string]bool{}
	rows, err := dbPool.Query(ctx, `SELECT domain FROM consolidated_company_domains WHERE scope_target_id = $1::uuid`, targetID)
	if err != nil {
		return 0, err
	}
	for rows.Next() {
		var dom string
		if rows.Scan(&dom) == nil {
			existing[CanonicalAssetKey(AssetKindRootDomains, dom)] = true
		}
	}
	rows.Close()

	missing := 0
	for k := range curSources {
		ck := CanonicalAssetKey(AssetKindRootDomains, k)
		if ck != "" && !existing[ck] {
			missing++
		}
	}
	return missing, nil
}

func countUnmergedWildcardSubdomains(ctx context.Context, targetID string) (int, error) {
	curSources, latestToolAt, _, _, err := CollectSubdomainsWithSources(ctx, dbPool, targetID)
	if err != nil {
		return 0, err
	}
	if latestToolAt.IsZero() || len(curSources) == 0 {
		return 0, nil
	}
	snapAt, err := newestSnapshotTakenAt(ctx, targetID, AssetKindSubdomains)
	if err != nil {
		return 0, err
	}
	if snapAt != nil && !latestToolAt.UTC().After(snapAt.UTC()) {
		return 0, nil
	}

	existing := map[string]bool{}
	rows, err := dbPool.Query(ctx, `SELECT subdomain FROM consolidated_subdomains WHERE scope_target_id = $1::uuid`, targetID)
	if err != nil {
		return 0, err
	}
	for rows.Next() {
		var sub string
		if rows.Scan(&sub) == nil {
			existing[CanonicalAssetKey(AssetKindSubdomains, sub)] = true
		}
	}
	rows.Close()

	missing := 0
	for k := range curSources {
		ck := CanonicalAssetKey(AssetKindSubdomains, k)
		if ck != "" && !existing[ck] {
			missing++
		}
	}
	return missing, nil
}

func countCurrentCompanyLiveWebServers(ctx context.Context, targetID string) int {
	var cnt int
	_ = dbPool.QueryRow(ctx, `
		SELECT COUNT(DISTINCT lws.url)::int
		  FROM live_web_servers lws
		  JOIN ip_port_scans ips ON lws.scan_id = ips.scan_id
		 WHERE ips.scope_target_id = $1::uuid
		   AND `+LatestIPPortScanFilter("ips")+`
		   AND lws.url IS NOT NULL AND lws.url <> ''`, targetID).Scan(&cnt)
	return cnt
}

func computeCompanyRecommendations(
	ctx context.Context,
	batch *progressBatchData,
	target targetRowInfo,
	prog *TargetProgress,
	now time.Time,
) ([]RecommendationItem, error) {
	var out []RecommendationItem

	// 1. merge: sources hold root domains that aren't in the list yet -> consolidate-root-domains
	if _, secPath := findLessonProgressInWorkflow(prog, "consolidate-root-domains"); secPath != "" {
		unmerged, err := countUnmergedCompanyRootDomains(ctx, target.ID)
		if err != nil {
			return nil, err
		}
		if unmerged > 0 {
			out = append(out, RecommendationItem{
				Kind:       "merge",
				TargetID:   target.ID,
				TargetType: target.Type,
				TargetName: target.ScopeTarget,
				Section:    secPath,
				Category:   LessonCategoryRecon,
				DoneToday:  false,
				Facts:      map[string]interface{}{"count": unmerged},
			})
		}
	}

	// 2. behind: network ranges came after the last port scan -> live-web-servers
	if _, secPath := findLessonProgressInWorkflow(prog, "live-web-servers"); secPath != "" {
		if scanSum, ok := batch.scanDone[target.ID]["ip_port_scan"]; ok && scanSum.Done && !scanSum.LatestFinishAt.IsZero() {
			behindCount, _, err := countBehindItems(ctx, target.ID, AssetKindNetworkRanges, scanSum.LatestFinishAt, nil)
			if err != nil {
				return nil, err
			}
			if behindCount > 0 {
				ts := scanSum.LatestFinishAt.UTC()
				out = append(out, RecommendationItem{
					Kind:       "behind",
					TargetID:   target.ID,
					TargetType: target.Type,
					TargetName: target.ScopeTarget,
					Section:    secPath,
					Category:   LessonCategoryRecon,
					DoneToday:  false,
					Facts: map[string]interface{}{
						"count":       behindCount,
						"last_run_at": ts,
					},
				})
			}
		}
	}

	// 3. skipped: steps skipped or tools turned off -> root-domains-api-key, then root-domains-no-key
	for _, secID := range []string{"root-domains-api-key", "root-domains-no-key"} {
		if lp, secPath := findLessonProgressInWorkflow(prog, secID); lp != nil {
			if steps := skippedStepKeys(lp); len(steps) > 0 {
				out = append(out, RecommendationItem{
					Kind:       "skipped",
					TargetID:   target.ID,
					TargetType: target.Type,
					TargetName: target.ScopeTarget,
					Section:    secPath,
					Category:   LessonCategoryRecon,
					DoneToday:  false,
					Facts:      map[string]interface{}{"steps": steps},
				})
			}
		}
	}

	// 4. age (always): root-domains-no-key
	if lp, secPath := findLessonProgressInWorkflow(prog, "root-domains-no-key"); lp != nil {
		lastAt := latestLessonStepAt(lp)
		facts := map[string]interface{}{}
		if lastAt != nil {
			facts["last_run_at"] = *lastAt
		}
		out = append(out, RecommendationItem{
			Kind:       "age",
			TargetID:   target.ID,
			TargetType: target.Type,
			TargetName: target.ScopeTarget,
			Section:    secPath,
			Category:   LessonCategoryRecon,
			DoneToday:  isWithin24Hours(lastAt, now),
			Facts:      facts,
		})
	}

	// 5. age (always): live-web-servers
	if lp, secPath := findLessonProgressInWorkflow(prog, "live-web-servers"); lp != nil {
		lastAt := latestLessonStepAt(lp)
		facts := map[string]interface{}{}
		if lastAt != nil {
			facts["last_run_at"] = *lastAt
		}
		if cnt := countCurrentCompanyLiveWebServers(ctx, target.ID); cnt > 0 {
			facts["count"] = cnt
		}
		out = append(out, RecommendationItem{
			Kind:       "age",
			TargetID:   target.ID,
			TargetType: target.Type,
			TargetName: target.ScopeTarget,
			Section:    secPath,
			Category:   LessonCategoryRecon,
			DoneToday:  isWithin24Hours(lastAt, now),
			Facts:      facts,
		})
	}

	// 6. age (always): cloud-assets-brute-force, then network-ranges
	for _, secID := range []string{"cloud-assets-brute-force", "network-ranges"} {
		if lp, secPath := findLessonProgressInWorkflow(prog, secID); lp != nil {
			lastAt := latestLessonStepAt(lp)
			facts := map[string]interface{}{}
			if lastAt != nil {
				facts["last_run_at"] = *lastAt
			}
			out = append(out, RecommendationItem{
				Kind:       "age",
				TargetID:   target.ID,
				TargetType: target.Type,
				TargetName: target.ScopeTarget,
				Section:    secPath,
				Category:   LessonCategoryRecon,
				DoneToday:  isWithin24Hours(lastAt, now),
				Facts:      facts,
			})
		}
	}

	return out, nil
}

func computeWildcardRecommendations(
	ctx context.Context,
	batch *progressBatchData,
	target targetRowInfo,
	prog *TargetProgress,
	parent *targetRowInfo,
	parentProg *TargetProgress,
	now time.Time,
) ([]RecommendationItem, error) {
	var out []RecommendationItem

	// 1. merge: sources hold subdomains that aren't in the list yet -> consolidate-round-1
	if _, secPath := findLessonProgressInWorkflow(prog, "consolidate-round-1"); secPath != "" {
		unmerged, err := countUnmergedWildcardSubdomains(ctx, target.ID)
		if err != nil {
			return nil, err
		}
		if unmerged > 0 {
			out = append(out, RecommendationItem{
				Kind:       "merge",
				TargetID:   target.ID,
				TargetType: target.Type,
				TargetName: target.ScopeTarget,
				Section:    secPath,
				Category:   LessonCategoryRecon,
				DoneToday:  false,
				Facts:      map[string]interface{}{"count": unmerged},
			})
		}
	}

	// 2. behind: subdomains came after the last httpx run -> consolidate-round-1
	if _, secPath := findLessonProgressInWorkflow(prog, "consolidate-round-1"); secPath != "" {
		if scanSum, ok := batch.scanDone[target.ID]["httpx"]; ok && scanSum.Done && !scanSum.LatestFinishAt.IsZero() {
			behindCount, _, err := countBehindItems(ctx, target.ID, AssetKindSubdomains, scanSum.LatestFinishAt, nil)
			if err != nil {
				return nil, err
			}
			if behindCount > 0 {
				ts := scanSum.LatestFinishAt.UTC()
				out = append(out, RecommendationItem{
					Kind:       "behind",
					TargetID:   target.ID,
					TargetType: target.Type,
					TargetName: target.ScopeTarget,
					Section:    secPath,
					Category:   LessonCategoryRecon,
					DoneToday:  false,
					Facts: map[string]interface{}{
						"count":       behindCount,
						"last_run_at": ts,
					},
				})
			}
		}
	}

	// 3. behind: subdomains came after the last brute force -> brute-force
	// Leave out names only brute force found itself. The history calls the second tool shuffledns_custom.
	if _, secPath := findLessonProgressInWorkflow(prog, "brute-force"); secPath != "" {
		var latestBF time.Time
		for _, kind := range []string{"shuffledns", "cewl", "shufflednscustom"} {
			if scanSum, ok := batch.scanDone[target.ID][kind]; ok && scanSum.Done && scanSum.LatestFinishAt.After(latestBF) {
				latestBF = scanSum.LatestFinishAt
			}
		}
		if !latestBF.IsZero() {
			excludeBF := map[string]bool{"shuffledns": true, "shuffledns_custom": true}
			behindCount, sources, err := countBehindItems(ctx, target.ID, AssetKindSubdomains, latestBF, excludeBF)
			if err != nil {
				return nil, err
			}
			if behindCount > 0 {
				ts := latestBF.UTC()
				facts := map[string]interface{}{
					"count":       behindCount,
					"last_run_at": ts,
				}
				if len(sources) > 0 {
					facts["sources"] = sources
				}
				out = append(out, RecommendationItem{
					Kind:       "behind",
					TargetID:   target.ID,
					TargetType: target.Type,
					TargetName: target.ScopeTarget,
					Section:    secPath,
					Category:   LessonCategoryRecon,
					DoneToday:  false,
					Facts:      facts,
				})
			}
		}
	}

	// 4. age (always): subdomain-scraping
	if lp, secPath := findLessonProgressInWorkflow(prog, "subdomain-scraping"); lp != nil {
		lastAt := latestLessonStepAt(lp)
		facts := map[string]interface{}{}
		if lastAt != nil {
			facts["last_run_at"] = *lastAt
		}
		out = append(out, RecommendationItem{
			Kind:       "age",
			TargetID:   target.ID,
			TargetType: target.Type,
			TargetName: target.ScopeTarget,
			Section:    secPath,
			Category:   LessonCategoryRecon,
			DoneToday:  isWithin24Hours(lastAt, now),
			Facts:      facts,
		})
	}

	// 5. sibling: the company has root domains that aren't finished -> company's wildcard-workflow
	if parent != nil && strings.EqualFold(parent.Type, "Company") && parentProg != nil {
		if lp, secPath := findLessonProgressInWorkflow(parentProg, "wildcard-workflow"); lp != nil && lp.Nested != nil {
			found := lp.Nested.Found - lp.Nested.LeftOut
			finished := lp.Nested.Finished
			waiting := found - finished
			if waiting > 0 {
				out = append(out, RecommendationItem{
					Kind:       "sibling",
					TargetID:   parent.ID,
					TargetType: parent.Type,
					TargetName: parent.ScopeTarget,
					Section:    secPath,
					Category:   LessonCategoryRecon,
					DoneToday:  false,
					Facts: map[string]interface{}{
						"found":    found,
						"finished": finished,
						"waiting":  waiting,
					},
				})
			}
		}
	}

	// 6. age (always): active-enumeration, then javascript-discovery
	for _, secID := range []string{"active-enumeration", "javascript-discovery"} {
		if lp, secPath := findLessonProgressInWorkflow(prog, secID); lp != nil {
			lastAt := latestLessonStepAt(lp)
			facts := map[string]interface{}{}
			if lastAt != nil {
				facts["last_run_at"] = *lastAt
			}
			out = append(out, RecommendationItem{
				Kind:       "age",
				TargetID:   target.ID,
				TargetType: target.Type,
				TargetName: target.ScopeTarget,
				Section:    secPath,
				Category:   LessonCategoryRecon,
				DoneToday:  isWithin24Hours(lastAt, now),
				Facts:      facts,
			})
		}
	}

	// 7. add_parent: no accessible company above it -> opens "Add a target" with Company selected
	if parent == nil || !strings.EqualFold(parent.Type, "Company") {
		out = append(out, RecommendationItem{
			Kind:       "add_parent",
			TargetID:   target.ID,
			TargetType: target.Type,
			TargetName: target.ScopeTarget,
			Section:    "",
			Category:   LessonCategoryRecon,
			DoneToday:  false,
			Facts: map[string]interface{}{
				"add_type": "Company",
			},
		})
	}

	return out, nil
}

func bestWaitingServerClues(
	ctx context.Context,
	batch *progressBatchData,
	parent targetRowInfo,
) int {
	foundServers, err := loadFoundServers(ctx, parent.ID)
	if err != nil || len(foundServers) == 0 {
		return 0
	}
	stepKey := strings.ToLower(strings.TrimSpace(parent.Type)) + "/url-workflow"
	children := batch.resolveChildrenForParent(parent, "URL")
	cache := map[string]*TargetProgress{}

	bestPoints := -1
	bestClues := 0
	for _, ch := range children {
		hist := batch.assets.ItemSummary(parent.ID, AssetKindWebServers, ch.ItemKey)
		if !ch.InCandidates && hist != nil && (hist.Gone || hist.Removed) {
			continue
		}
		if batch.isItemLeftOut(parent.ID, stepKey, ch.ItemKey) {
			continue
		}
		if ch.TargetID != "" {
			if cp := batch.computeTarget(ch.TargetID, cache, map[string]bool{}); cp != nil && cp.allDone && cp.LessonsTotal > 0 {
				continue
			}
		}
		// Match server entry by itemKey or normalized Name.
		srv := foundServers[ch.ItemKey]
		if srv == nil {
			srv = foundServers[normalizeURLMatchKey(ch.Name)]
		}
		if srv == nil {
			continue
		}
		if srv.Points > bestPoints || (srv.Points == bestPoints && len(srv.Clues) > bestClues) {
			bestPoints = srv.Points
			bestClues = len(srv.Clues)
		}
	}
	return bestClues
}

func computeURLRecommendations(
	ctx context.Context,
	batch *progressBatchData,
	target targetRowInfo,
	prog *TargetProgress,
	parent *targetRowInfo,
	parentProg *TargetProgress,
	now time.Time,
) ([]RecommendationItem, error) {
	var out []RecommendationItem

	// 1. sibling: the parent has servers that aren't finished -> parent's url-workflow
	if parent != nil && parentProg != nil {
		if lp, secPath := findLessonProgressInWorkflow(parentProg, "url-workflow"); lp != nil && lp.Nested != nil {
			found := lp.Nested.Found - lp.Nested.LeftOut
			finished := lp.Nested.Finished
			waiting := found - finished
			if waiting > 0 {
				bestClues := bestWaitingServerClues(ctx, batch, *parent)
				facts := map[string]interface{}{
					"found":      found,
					"finished":   finished,
					"waiting":    waiting,
					"best_clues": bestClues,
				}
				out = append(out, RecommendationItem{
					Kind:       "sibling",
					TargetID:   parent.ID,
					TargetType: parent.Type,
					TargetName: parent.ScopeTarget,
					Section:    secPath,
					Category:   LessonCategoryRecon,
					DoneToday:  false,
					Facts:      facts,
				})
			}
		}
	}

	// 2. age (has parent): Wildcard -> subdomain-scraping, Company -> live-web-servers
	if parent != nil && parentProg != nil {
		parentTypeLower := strings.ToLower(strings.TrimSpace(parent.Type))
		parentSecID := ""
		if parentTypeLower == "wildcard" {
			parentSecID = "subdomain-scraping"
		} else if parentTypeLower == "company" {
			parentSecID = "live-web-servers"
		}
		if parentSecID != "" {
			if lp, secPath := findLessonProgressInWorkflow(parentProg, parentSecID); lp != nil {
				lastAt := latestLessonStepAt(lp)
				facts := map[string]interface{}{}
				if lastAt != nil {
					facts["last_run_at"] = *lastAt
				}
				if parentTypeLower == "company" {
					if cnt := countCurrentCompanyLiveWebServers(ctx, parent.ID); cnt > 0 {
						facts["count"] = cnt
					}
				}
				out = append(out, RecommendationItem{
					Kind:       "age",
					TargetID:   parent.ID,
					TargetType: parent.Type,
					TargetName: parent.ScopeTarget,
					Section:    secPath,
					Category:   LessonCategoryRecon,
					DoneToday:  isWithin24Hours(lastAt, now),
					Facts:      facts,
				})
			}
		}
	}

	// 3. add_parent: no parent, and the address is a name, not an IP -> opens "Add a target" with *.root-domain
	if parent == nil {
		host := hostFromURL(target.ScopeTarget)
		if host != "" && !isIPLiteralHost(host) {
			if rootDomain := WholeDomainOf(host); rootDomain != "" {
				out = append(out, RecommendationItem{
					Kind:       "add_parent",
					TargetID:   target.ID,
					TargetType: target.Type,
					TargetName: target.ScopeTarget,
					Section:    "",
					Category:   LessonCategoryRecon,
					DoneToday:  false,
					Facts: map[string]interface{}{
						"add_type": "Wildcard",
						"wildcard": "*." + rootDomain,
					},
				})
			}
		}
	}

	// 4. age (always): its own live-crawling (Enumeration)
	if lp, secPath := findLessonProgressInWorkflow(prog, "live-crawling"); lp != nil {
		lastAt := latestLessonStepAt(lp)
		facts := map[string]interface{}{}
		if lastAt != nil {
			facts["last_run_at"] = *lastAt
		}
		out = append(out, RecommendationItem{
			Kind:       "age",
			TargetID:   target.ID,
			TargetType: target.Type,
			TargetName: target.ScopeTarget,
			Section:    secPath,
			Category:   LessonCategoryEnumeration,
			DoneToday:  isWithin24Hours(lastAt, now),
			Facts:      facts,
		})
	}

	return out, nil
}
