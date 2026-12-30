package utils

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/gorilla/mux"
)

var validAssetSectionSlugRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,80}$`)

type assetCountsJSON struct {
	Now           int `json:"now"`
	New           int `json:"new"`
	Back          int `json:"back"`
	Gone          int `json:"gone"`
	GoneSinceLast int `json:"gone_since_last"`
}

type assetLastAnswerJSON struct {
	Status  int    `json:"status,omitempty"`
	Title   string `json:"title,omitempty"`
	IP      string `json:"ip,omitempty"`
	Owner   string `json:"owner,omitempty"`
	ASN     string `json:"asn,omitempty"`
	Country string `json:"country,omitempty"`
	Clues   int    `json:"clues,omitempty"`
}

type assetListItemJSON struct {
	Item          string               `json:"item"`
	Label         string               `json:"label"`
	Tag           string               `json:"tag"`
	GoneSinceLast bool                 `json:"gone_since_last,omitempty"`
	FoundBy       []string             `json:"found_by"`
	FirstFound    *time.Time           `json:"first_found,omitempty"`
	LastFound     *time.Time           `json:"last_found,omitempty"`
	RemovedAt     *time.Time           `json:"removed_at,omitempty"`
	GoneSince     *time.Time           `json:"gone_since,omitempty"`
	InScans       []bool               `json:"in_scans"`
	LastAnswer    *assetLastAnswerJSON `json:"last_answer,omitempty"`
	TargetID      *string              `json:"target_id,omitempty"`
	Percent       *int                 `json:"percent,omitempty"`
}

type assetListResponse struct {
	Newest       *time.Time          `json:"newest"`
	ComparedWith *time.Time          `json:"compared_with"`
	Counts       assetCountsJSON     `json:"counts"`
	Scans        []time.Time         `json:"scans"`
	Total        int                 `json:"total"`
	Items        []assetListItemJSON `json:"items"`
}

type assetScanPointJSON struct {
	Number    int       `json:"number"`
	TakenAt   time.Time `json:"taken_at"`
	Total     int       `json:"total"`
	New       int       `json:"new"`
	Back      int       `json:"back"`
	Gone      int       `json:"gone"`
	NewItems  []string  `json:"new_items"`
	BackItems []string  `json:"back_items"`
	GoneItems []string  `json:"gone_items"`
}

type assetScansResponse struct {
	Kind  string               `json:"kind"`
	Scans []assetScanPointJSON `json:"scans"`
}

type assetChangeItemJSON struct {
	Item      string     `json:"item"`
	Label     string     `json:"label"`
	Tag       string     `json:"tag"`
	FoundBy   []string   `json:"found_by"`
	GoneSince *time.Time `json:"gone_since,omitempty"`
	RemovedAt *time.Time `json:"removed_at,omitempty"`
}

type assetStepChangeJSON struct {
	New  int `json:"new"`
	Back int `json:"back"`
}

type assetChangesResponse struct {
	Kind         *string                        `json:"kind"`
	Newest       *time.Time                     `json:"newest,omitempty"`
	ComparedWith *time.Time                     `json:"compared_with,omitempty"`
	Merged       bool                           `json:"merged"`
	New          int                            `json:"new"`
	Back         int                            `json:"back"`
	Gone         int                            `json:"gone"`
	AllRan       bool                           `json:"all_ran"`
	Items        []assetChangeItemJSON          `json:"items"`
	Steps        map[string]assetStepChangeJSON `json:"steps"`
}

func loadSnapshotsForTargetKind(ctx context.Context, scopeTargetID, kind string) ([]AssetSnapshot, error) {
	rows, err := dbPool.Query(ctx, `
		SELECT scope_target_id::text, kind, number, taken_at, total
		  FROM asset_snapshots
		 WHERE scope_target_id = $1::uuid AND kind = $2
		 ORDER BY number ASC`, scopeTargetID, kind)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var snaps []AssetSnapshot
	for rows.Next() {
		var s AssetSnapshot
		if err := rows.Scan(&s.ScopeTargetID, &s.Kind, &s.Number, &s.TakenAt, &s.Total); err != nil {
			return nil, err
		}
		snaps = append(snaps, s)
	}
	return snaps, rows.Err()
}

// HandleGetScopeTargetAssets serves GET /scopetarget/{id}/assets?kind=&view=&q=&limit=&offset=.
func HandleGetScopeTargetAssets(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	scopeTargetID := mux.Vars(r)["id"]
	kind := strings.TrimSpace(r.URL.Query().Get("kind"))
	if !ValidAssetKind(kind) {
		http.Error(w, "Invalid kind; expected network_ranges, root_domains, subdomains, or web_servers", http.StatusBadRequest)
		return
	}
	view := strings.TrimSpace(r.URL.Query().Get("view"))
	if view == "" {
		view = "now"
	}
	if view != "now" && view != "new" && view != "gone" {
		http.Error(w, "Invalid view; expected now, new, or gone", http.StatusBadRequest)
		return
	}

	limit := 200
	if rawLim := strings.TrimSpace(r.URL.Query().Get("limit")); rawLim != "" {
		v, err := strconv.Atoi(rawLim)
		if err != nil || v < 1 || v > 1000 {
			http.Error(w, "Invalid limit; expected 1..1000", http.StatusBadRequest)
			return
		}
		limit = v
	}
	offset := 0
	if rawOff := strings.TrimSpace(r.URL.Query().Get("offset")); rawOff != "" {
		v, err := strconv.Atoi(rawOff)
		if err != nil || v < 0 {
			http.Error(w, "Invalid offset; expected >= 0", http.StatusBadRequest)
			return
		}
		offset = v
	}
	qStr := strings.TrimSpace(r.URL.Query().Get("q"))

	var targetType string
	if err := dbPool.QueryRow(ctx, `SELECT type FROM scope_targets WHERE id = $1::uuid`, scopeTargetID).Scan(&targetType); err != nil {
		http.Error(w, "Scope target not found", http.StatusNotFound)
		return
	}

	snaps, err := loadSnapshotsForTargetKind(ctx, scopeTargetID, kind)
	if err != nil {
		http.Error(w, "Failed to load asset snapshots", http.StatusInternalServerError)
		return
	}

	resp := assetListResponse{
		Scans: []time.Time{},
		Items: []assetListItemJSON{},
	}
	if len(snaps) == 0 {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(resp)
		return
	}

	newestSnap := snaps[len(snaps)-1]
	newestTime := newestSnap.TakenAt
	resp.Newest = &newestTime

	comparedNum := 0
	if idx := ComparedSnapshotIndex(snaps, len(snaps)-1); idx >= 0 {
		comparedNum = snaps[idx].Number
		ct := snaps[idx].TakenAt
		resp.ComparedWith = &ct
	}

	chain := BuildSnapshotChain(snaps)
	slotSnaps := chain
	if len(slotSnaps) > 6 {
		slotSnaps = slotSnaps[len(slotSnaps)-6:]
	}
	resp.Scans = make([]time.Time, len(slotSnaps))
	for i, s := range slotSnaps {
		resp.Scans[i] = s.TakenAt
	}
	timeByNo := make(map[int]time.Time, len(snaps))
	for _, s := range snaps {
		timeByNo[s.Number] = s.TakenAt
	}

	// Single SQL query for global counts (independent of q/limit/offset).
	var counts assetCountsJSON
	err = dbPool.QueryRow(ctx, `
		WITH per_item AS (
			SELECT item,
			       BOOL_OR(to_number IS NULL) AS is_now,
			       MIN(from_number) AS min_from,
			       MAX(from_number) FILTER (WHERE to_number IS NULL) AS cur_from,
			       MAX(to_number) FILTER (WHERE to_number IS NOT NULL) AS max_to,
			       BOOL_OR($3::int > 0 AND from_number <= $3::int AND (to_number IS NULL OR (to_number >= $3::int AND removed_at IS NULL))) AS in_cmp,
			       BOOL_OR(to_number IS NOT NULL AND removed_at IS NULL) AS had_unremoved_closed,
			       BOOL_OR(to_number IS NOT NULL AND removed_at IS NOT NULL) AS had_removed_closed
			  FROM asset_history
			 WHERE scope_target_id = $1::uuid AND kind = $2
			 GROUP BY item
		)
		SELECT
			COUNT(*) FILTER (WHERE is_now)::int,
			COUNT(*) FILTER (WHERE is_now AND $3::int > 0 AND min_from > $3::int)::int,
			COUNT(*) FILTER (WHERE is_now AND $3::int > 0 AND min_from <= $3::int AND (NOT in_cmp OR (cur_from > $3::int AND had_removed_closed)))::int,
			COUNT(*) FILTER (WHERE NOT is_now AND had_unremoved_closed)::int,
			COUNT(*) FILTER (WHERE NOT is_now AND had_unremoved_closed AND $3::int > 0 AND max_to >= $3::int)::int
		  FROM per_item`,
		scopeTargetID, kind, comparedNum).Scan(&counts.Now, &counts.New, &counts.Back, &counts.Gone, &counts.GoneSinceLast)
	if err != nil {
		http.Error(w, "Failed to count asset history", http.StatusInternalServerError)
		return
	}
	resp.Counts = counts

	// Filter, sort, and paginate in SQL so 50,000+ subdomains stay fast.
	var viewFilter string
	var orderClause string
	switch view {
	case "now":
		viewFilter = `is_now`
		orderClause = `tag_rank ASC, item ASC`
	case "new":
		viewFilter = `is_now AND tag IN ('new', 'back')`
		orderClause = `tag_rank ASC, item ASC`
	case "gone":
		viewFilter = `NOT is_now AND had_unremoved_closed`
		orderClause = `max_to DESC, item ASC`
	}

	pageSQL := fmt.Sprintf(`
		WITH per_item AS (
			SELECT item,
			       (ARRAY_AGG(label ORDER BY from_number DESC))[1] AS label,
			       BOOL_OR(to_number IS NULL) AS is_now,
			       MIN(from_number) AS min_from,
			       MAX(from_number) FILTER (WHERE to_number IS NULL) AS cur_from,
			       COALESCE(MAX(to_number) FILTER (WHERE to_number IS NOT NULL), 0) AS max_to,
			       BOOL_OR($3::int > 0 AND from_number <= $3::int AND (to_number IS NULL OR (to_number >= $3::int AND removed_at IS NULL))) AS in_cmp,
			       BOOL_OR(to_number IS NOT NULL AND removed_at IS NULL) AS had_unremoved_closed,
			       BOOL_OR(to_number IS NOT NULL AND removed_at IS NOT NULL) AS had_removed_closed
			  FROM asset_history
			 WHERE scope_target_id = $1::uuid AND kind = $2
			 GROUP BY item
		),
		tagged AS (
			SELECT item, label, is_now, max_to, had_unremoved_closed,
			       CASE
			         WHEN is_now AND $3::int > 0 AND min_from > $3::int THEN 'new'
			         WHEN is_now AND $3::int > 0 AND min_from <= $3::int AND (NOT in_cmp OR (cur_from > $3::int AND had_removed_closed)) THEN 'back'
			         WHEN NOT is_now AND had_unremoved_closed THEN 'gone'
			         ELSE ''
			       END AS tag,
			       CASE
			         WHEN is_now AND $3::int > 0 AND min_from > $3::int THEN 0
			         WHEN is_now AND $3::int > 0 AND min_from <= $3::int AND (NOT in_cmp OR (cur_from > $3::int AND had_removed_closed)) THEN 1
			         ELSE 2
			       END AS tag_rank
			  FROM per_item
		),
		filtered AS (
			SELECT item, label, tag, tag_rank, max_to
			  FROM tagged
			 WHERE (%s)
			   AND ($4 = '' OR item ILIKE '%%' || $4 || '%%' OR label ILIKE '%%' || $4 || '%%')
		)
		SELECT item, COUNT(*) OVER()::int AS total_matching
		  FROM filtered
		 ORDER BY %s
		 LIMIT $5 OFFSET $6`, viewFilter, orderClause)

	pRows, err := dbPool.Query(ctx, pageSQL, scopeTargetID, kind, comparedNum, qStr, limit, offset)
	if err != nil {
		http.Error(w, "Failed to query asset list", http.StatusInternalServerError)
		return
	}
	pageItemKeys := make([]string, 0, limit)
	for pRows.Next() {
		var k string
		var tot int
		if serr := pRows.Scan(&k, &tot); serr == nil {
			pageItemKeys = append(pageItemKeys, k)
			resp.Total = tot
		}
	}
	pRows.Close()
	if err := pRows.Err(); err != nil {
		http.Error(w, "Failed to read asset list", http.StatusInternalServerError)
		return
	}

	if len(pageItemKeys) == 0 {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(resp)
		return
	}

	// Fetch full stays ONLY for the returned page of items (<= limit).
	stRows, err := dbPool.Query(ctx, `
		SELECT scope_target_id::text, kind, item, label, from_number, to_number, found_by, removed_at
		  FROM asset_history
		 WHERE scope_target_id = $1::uuid AND kind = $2 AND item = ANY($3::text[])
		 ORDER BY item, from_number ASC`,
		scopeTargetID, kind, pageItemKeys)
	if err != nil {
		http.Error(w, "Failed to load item stays", http.StatusInternalServerError)
		return
	}
	staysByItem := make(map[string][]AssetStay, len(pageItemKeys))
	for stRows.Next() {
		var st AssetStay
		if serr := stRows.Scan(&st.ScopeTargetID, &st.Kind, &st.Item, &st.Label, &st.FromNumber, &st.ToNumber, &st.FoundBy, &st.RemovedAt); serr == nil {
			staysByItem[st.Item] = append(staysByItem[st.Item], st)
		}
	}
	stRows.Close()

	// Load last_answer enrichment ONLY for the returned page.
	lastAnswerByItem := loadAssetLastAnswers(ctx, scopeTargetID, targetType, kind, pageItemKeys)

	// Load linked/accessible child target_id + percent ONLY for web_servers / root_domains.
	var childLinkByItem map[string]struct {
		targetID string
		percent  int
	}
	if kind == AssetKindWebServers || kind == AssetKindRootDomains {
		childLinkByItem = loadAccessibleChildLinksForAssets(ctx, scopeTargetID, targetType, kind, AuthUserFromContext(ctx))
	}

	resp.Items = make([]assetListItemJSON, 0, len(pageItemKeys))
	for _, k := range pageItemKeys {
		stays := staysByItem[k]
		if len(stays) == 0 {
			continue
		}
		sum := summarizeStays(stays, snaps, timeByNo, newestSnap.Number, comparedNum)
		inScans := make([]bool, len(slotSnaps))
		for i, sl := range slotSnaps {
			inScans[i] = itemPresentInSnapshot(stays, sl.Number)
		}
		row := assetListItemJSON{
			Item:          sum.Item,
			Label:         sum.Label,
			Tag:           sum.Tag,
			GoneSinceLast: sum.GoneSinceLast,
			FoundBy:       sum.FoundBy,
			FirstFound:    sum.FirstFound,
			LastFound:     sum.LastFound,
			RemovedAt:     sum.RemovedAt,
			GoneSince:     sum.GoneSince,
			InScans:       inScans,
			LastAnswer:    lastAnswerByItem[k],
		}
		if childLinkByItem != nil {
			if link, ok := childLinkByItem[k]; ok {
				tid := link.targetID
				pct := link.percent
				row.TargetID = &tid
				row.Percent = &pct
			}
		}
		resp.Items = append(resp.Items, row)
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(resp)
}

func itemPresentInSnapshot(stays []AssetStay, snapNum int) bool {
	for _, st := range stays {
		if st.FromNumber <= snapNum && (st.ToNumber == nil || *st.ToNumber >= snapNum) {
			return true
		}
	}
	return false
}

func loadAssetLastAnswers(ctx context.Context, scopeTargetID, targetType, kind string, keys []string) map[string]*assetLastAnswerJSON {
	out := make(map[string]*assetLastAnswerJSON)
	if len(keys) == 0 {
		return out
	}
	keySet := make(map[string]bool, len(keys))
	for _, k := range keys {
		keySet[k] = true
	}

	switch kind {
	case AssetKindSubdomains:
		rows, err := dbPool.Query(ctx, `
			SELECT url, COALESCE(status_code, 0), COALESCE(title, ''), COALESCE(ip_address, '')
			  FROM target_urls
			 WHERE scope_target_id = $1::uuid
			 ORDER BY COALESCE(no_longer_live, false) ASC, updated_at DESC`, scopeTargetID)
		if err == nil {
			defer rows.Close()
			for rows.Next() {
				var rawURL, title, ip string
				var status int
				if rows.Scan(&rawURL, &status, &title, &ip) == nil {
					if u, perr := url.Parse(NormalizeURL(rawURL)); perr == nil {
						host := strings.ToLower(u.Hostname())
						if keySet[host] && out[host] == nil && (status > 0 || title != "" || ip != "") {
							out[host] = &assetLastAnswerJSON{
								Status: status,
								Title:  strings.TrimSpace(title),
								IP:     strings.TrimSpace(ip),
							}
						}
					}
				}
			}
		}

	case AssetKindWebServers:
		if strings.EqualFold(targetType, "Company") {
			rows, err := dbPool.Query(ctx, `
				SELECT lws.url, COALESCE(lws.status_code, 0), COALESCE(lws.title, ''), COALESCE(host(lws.ip_address), '')
				  FROM live_web_servers lws
				  JOIN ip_port_scans ips ON lws.scan_id = ips.scan_id
				 WHERE ips.scope_target_id = $1::uuid
				 ORDER BY ips.created_at DESC`, scopeTargetID)
			if err == nil {
				defer rows.Close()
				for rows.Next() {
					var rawURL, title, ip string
					var status int
					if rows.Scan(&rawURL, &status, &title, &ip) == nil {
						k := CanonicalAssetKey(AssetKindWebServers, rawURL)
						if keySet[k] && out[k] == nil && (status > 0 || title != "" || ip != "") {
							out[k] = &assetLastAnswerJSON{
								Status: status,
								Title:  strings.TrimSpace(title),
								IP:     strings.TrimSpace(ip),
							}
						}
					}
				}
			}
		}
		// Wildcard target_urls (also supplements Company metadata/clues if present).
		rows, err := dbPool.Query(ctx, `
			SELECT url, COALESCE(status_code, 0), COALESCE(title, ''), COALESCE(ip_address, ''),
			       COALESCE(CASE WHEN jsonb_typeof(clues) = 'array' THEN jsonb_array_length(clues) ELSE 0 END, 0)
			  FROM target_urls
			 WHERE scope_target_id = $1::uuid
			 ORDER BY updated_at DESC`, scopeTargetID)
		if err == nil {
			defer rows.Close()
			for rows.Next() {
				var rawURL, title, ip string
				var status, clueCount int
				if rows.Scan(&rawURL, &status, &title, &ip, &clueCount) == nil {
					k := CanonicalAssetKey(AssetKindWebServers, rawURL)
					if keySet[k] && (status > 0 || title != "" || ip != "" || clueCount > 0) {
						if existing := out[k]; existing != nil {
							if existing.Status == 0 {
								existing.Status = status
							}
							if existing.Title == "" {
								existing.Title = strings.TrimSpace(title)
							}
							if existing.IP == "" {
								existing.IP = strings.TrimSpace(ip)
							}
							if clueCount > existing.Clues {
								existing.Clues = clueCount
							}
						} else {
							out[k] = &assetLastAnswerJSON{
								Status: status,
								Title:  strings.TrimSpace(title),
								IP:     strings.TrimSpace(ip),
								Clues:  clueCount,
							}
						}
					}
				}
			}
		}

	case AssetKindNetworkRanges:
		rows, err := dbPool.Query(ctx, `
			SELECT cidr_block, COALESCE(organization, ''), COALESCE(description, ''), COALESCE(asn, ''), COALESCE(country, '')
			  FROM consolidated_network_ranges
			 WHERE scope_target_id = $1::uuid`, scopeTargetID)
		if err == nil {
			defer rows.Close()
			for rows.Next() {
				var cidr, org, desc, asn, country string
				if rows.Scan(&cidr, &org, &desc, &asn, &country) == nil {
					k := CanonicalAssetKey(AssetKindNetworkRanges, cidr)
					if !keySet[k] || out[k] != nil {
						continue
					}
					owner := strings.TrimSpace(org)
					if owner == "" {
						owner = strings.TrimSpace(desc)
					}
					if owner != "" || asn != "" || country != "" {
						out[k] = &assetLastAnswerJSON{
							Owner:   owner,
							ASN:     strings.TrimSpace(asn),
							Country: strings.TrimSpace(country),
						}
					}
				}
			}
		}
		// Fallback to historical scan tables for gone network ranges.
		missing := false
		for _, k := range keys {
			if out[k] == nil {
				missing = true
				break
			}
		}
		if missing {
			hRows, herr := dbPool.Query(ctx, `
				SELECT inr.cidr_block, COALESCE(inr.organization, ''), COALESCE(inr.description, ''), COALESCE(inr.asn, ''), COALESCE(inr.country, '')
				  FROM intel_network_ranges inr
				  JOIN amass_intel_scans ais ON inr.scan_id = ais.scan_id
				 WHERE ais.scope_target_id = $1::uuid
				 UNION ALL
				SELECT mnr.cidr_block, COALESCE(mnr.organization, ''), '', COALESCE(mnr.asn, ''), COALESCE(mnr.country, '')
				  FROM metabigor_network_ranges mnr
				  JOIN metabigor_company_scans mcs ON mnr.scan_id = mcs.scan_id
				 WHERE mcs.scope_target_id = $1::uuid`, scopeTargetID)
			if herr == nil {
				defer hRows.Close()
				for hRows.Next() {
					var cidr, org, desc, asn, country string
					if hRows.Scan(&cidr, &org, &desc, &asn, &country) == nil {
						k := CanonicalAssetKey(AssetKindNetworkRanges, cidr)
						if !keySet[k] || out[k] != nil {
							continue
						}
						owner := strings.TrimSpace(org)
						if owner == "" {
							owner = strings.TrimSpace(desc)
						}
						if owner != "" || asn != "" || country != "" {
							out[k] = &assetLastAnswerJSON{
								Owner:   owner,
								ASN:     strings.TrimSpace(asn),
								Country: strings.TrimSpace(country),
							}
						}
					}
				}
			}
		}
	}
	return out
}

func loadAccessibleChildLinksForAssets(
	ctx context.Context,
	parentID, parentType, kind string,
	user *AuthUser,
) map[string]struct {
	targetID string
	percent  int
} {
	out := make(map[string]struct {
		targetID string
		percent  int
	})
	childType := "URL"
	if kind == AssetKindRootDomains {
		childType = "Wildcard"
	}
	d, err := loadProgressBatch(ctx, []string{parentID}, user)
	if err != nil {
		return out
	}
	parent, ok := d.targetsByID[parentID]
	if !ok {
		return out
	}
	cache := map[string]*TargetProgress{}
	for _, ch := range d.resolveChildrenForParent(parent, childType) {
		if ch.TargetID == "" {
			continue
		}
		// resolveChildrenForParent only includes targets from d.allAccessible (strictly filtered by user RBAC).
		pct := 0
		if cp := d.computeTarget(ch.TargetID, cache, map[string]bool{}); cp != nil {
			pct = cp.Percent
		}
		histKey := childHistoryKeyForType(childType, ch.ItemKey)
		out[histKey] = struct {
			targetID string
			percent  int
		}{targetID: ch.TargetID, percent: pct}
	}
	return out
}

// HandleGetScopeTargetAssetScans serves GET /scopetarget/{id}/asset-scans?kind=subdomains.
// Returns the newest 12 scans of the 24h chain with new, back, gone counts and up to 5 sample names each.
func HandleGetScopeTargetAssetScans(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	scopeTargetID := mux.Vars(r)["id"]
	kind := strings.TrimSpace(r.URL.Query().Get("kind"))
	if !ValidAssetKind(kind) {
		http.Error(w, "Invalid kind; expected network_ranges, root_domains, subdomains, or web_servers", http.StatusBadRequest)
		return
	}

	snaps, err := loadSnapshotsForTargetKind(ctx, scopeTargetID, kind)
	if err != nil {
		http.Error(w, "Failed to load asset snapshots", http.StatusInternalServerError)
		return
	}

	resp := assetScansResponse{
		Kind:  kind,
		Scans: []assetScanPointJSON{},
	}
	if len(snaps) == 0 {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(resp)
		return
	}

	chain := BuildSnapshotChain(snaps)
	start := 0
	if len(chain) > 12 {
		start = len(chain) - 12
	}
	window := chain[start:]

	// For each point in window, determine its predecessor snapshot number in chain (0 for the very first scan).
	curNums := make([]int, len(window))
	prevNums := make([]int, len(window))
	for i, s := range window {
		curNums[i] = s.Number
		if start+i > 0 {
			prevNums[i] = chain[start+i-1].Number
		} else {
			prevNums[i] = 0
		}
	}

	// Single grouped SQL query across the <=12 chain points (stays fast on 50,000+ rows).
	qRows, err := dbPool.Query(ctx, `
		WITH pts AS (
			SELECT cur_num, prev_num
			  FROM unnest($3::int[], $4::int[]) AS u(cur_num, prev_num)
		),
		per_pt_item AS (
			SELECT p.cur_num, p.prev_num, h.item,
			       (ARRAY_AGG(h.label ORDER BY h.from_number DESC))[1] AS label,
			       MIN(h.from_number) AS min_from,
			       BOOL_OR(h.from_number <= p.cur_num AND (h.to_number IS NULL OR h.to_number >= p.cur_num)) AS in_cur,
			       BOOL_OR(p.prev_num > 0 AND h.from_number <= p.prev_num AND (h.to_number IS NULL OR (h.to_number >= p.prev_num AND h.removed_at IS NULL))) AS in_prev,
			       BOOL_OR(p.prev_num > 0 AND h.from_number > p.prev_num AND h.from_number <= p.cur_num) AS started_after_prev,
			       BOOL_OR(h.to_number IS NOT NULL AND h.to_number < p.cur_num AND h.removed_at IS NOT NULL) AS had_removed_before_cur,
			       BOOL_OR(p.prev_num > 0 AND h.to_number IS NOT NULL AND h.to_number >= p.prev_num AND h.to_number < p.cur_num AND h.removed_at IS NULL) AS closed_unremoved_since_prev
			  FROM pts p
			  JOIN asset_history h
			    ON h.scope_target_id = $1::uuid
			   AND h.kind = $2
			   AND h.from_number <= p.cur_num
			 GROUP BY p.cur_num, p.prev_num, h.item
		),
		classified AS (
			SELECT cur_num, item, label,
			       CASE
			         WHEN prev_num > 0 AND in_cur AND min_from > prev_num THEN 'new'
			         WHEN prev_num > 0 AND in_cur AND min_from <= prev_num AND (NOT in_prev OR (started_after_prev AND had_removed_before_cur)) THEN 'back'
			         WHEN prev_num > 0 AND NOT in_cur AND closed_unremoved_since_prev THEN 'gone'
			         ELSE ''
			       END AS change_tag
			  FROM per_pt_item
		)
		SELECT cur_num,
		       COUNT(*) FILTER (WHERE change_tag = 'new')::int AS n_new,
		       COUNT(*) FILTER (WHERE change_tag = 'back')::int AS n_back,
		       COUNT(*) FILTER (WHERE change_tag = 'gone')::int AS n_gone,
		       COALESCE((ARRAY_AGG(label ORDER BY item ASC) FILTER (WHERE change_tag = 'new'))[1:5], '{}'::text[]) AS new_items,
		       COALESCE((ARRAY_AGG(label ORDER BY item ASC) FILTER (WHERE change_tag = 'back'))[1:5], '{}'::text[]) AS back_items,
		       COALESCE((ARRAY_AGG(label ORDER BY item ASC) FILTER (WHERE change_tag = 'gone'))[1:5], '{}'::text[]) AS gone_items
		  FROM classified
		 GROUP BY cur_num`,
		scopeTargetID, kind, curNums, prevNums)
	if err != nil {
		http.Error(w, "Failed to compute scan history", http.StatusInternalServerError)
		return
	}
	statsByNum := make(map[int]assetScanPointJSON, len(window))
	for qRows.Next() {
		var pt assetScanPointJSON
		if serr := qRows.Scan(&pt.Number, &pt.New, &pt.Back, &pt.Gone, &pt.NewItems, &pt.BackItems, &pt.GoneItems); serr == nil {
			statsByNum[pt.Number] = pt
		}
	}
	qRows.Close()

	resp.Scans = make([]assetScanPointJSON, 0, len(window))
	for _, s := range window {
		pt := statsByNum[s.Number]
		pt.Number = s.Number
		pt.TakenAt = s.TakenAt
		pt.Total = s.Total
		if pt.NewItems == nil {
			pt.NewItems = []string{}
		}
		if pt.BackItems == nil {
			pt.BackItems = []string{}
		}
		if pt.GoneItems == nil {
			pt.GoneItems = []string{}
		}
		resp.Scans = append(resp.Scans, pt)
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(resp)
}

// ---------------------------------------------------------------------------
// GET /scopetarget/{id}/asset-changes?section=subdomain-scraping
// ---------------------------------------------------------------------------

type lessonAssetMapping struct {
	kind          string // "", "network_ranges", "root_domains", "subdomains", "web_servers"
	tools         []string
	stepKeyByTool map[string]string
	isConsolidate bool
	consolidateSK string // e.g. "wildcard/consolidate-round-1/consolidate" when consolidate lesson tracks both subdomains & web_servers
}

func builtinLessonAssetMapping(wf, section string) *lessonAssetMapping {
	m := &lessonAssetMapping{
		stepKeyByTool: map[string]string{},
	}

	switch wf + "/" + section {
	case "company/network-ranges":
		m.kind = AssetKindNetworkRanges
		m.tools = []string{"amass_intel", "metabigor"}
		m.stepKeyByTool = map[string]string{
			"amass_intel": "company/network-ranges/amass-intel",
			"metabigor":   "company/network-ranges/metabigor-company",
		}
	case "company/live-web-servers":
		m.kind = AssetKindWebServers
		m.tools = []string{"ip_port_scan"}
		m.stepKeyByTool = map[string]string{
			"ip_port_scan": "company/live-web-servers/ip-port",
		}
	case "company/root-domains-no-key":
		m.kind = AssetKindRootDomains
		m.tools = []string{"google_dorking", "ctl_company", "reverse_whois"}
		m.stepKeyByTool = map[string]string{
			"google_dorking": "company/root-domains-no-key/google-dorking",
			"ctl_company":    "company/root-domains-no-key/ctl-company",
			"reverse_whois":  "company/root-domains-no-key/reverse-whois",
		}
	case "company/root-domains-api-key":
		m.kind = AssetKindRootDomains
		m.tools = []string{"securitytrails_company", "censys_company", "github_recon", "shodan_company"}
		m.stepKeyByTool = map[string]string{
			"securitytrails_company": "company/root-domains-api-key/securitytrails-company",
			"censys_company":         "company/root-domains-api-key/censys-company",
			"github_recon":           "company/root-domains-api-key/github-recon",
			"shodan_company":         "company/root-domains-api-key/shodan-company",
		}
	case "company/consolidate-root-domains":
		m.kind = AssetKindRootDomains
		m.isConsolidate = true
		m.consolidateSK = "company/consolidate-root-domains/consolidate"
	case "wildcard/active-enumeration":
		m.kind = AssetKindSubdomains
		m.tools = []string{"amass"}
		m.stepKeyByTool = map[string]string{
			"amass": "wildcard/active-enumeration/amass",
		}
	case "wildcard/subdomain-scraping":
		m.kind = AssetKindSubdomains
		m.tools = []string{"sublist3r", "assetfinder", "ctl", "subfinder", "gau"}
		m.stepKeyByTool = map[string]string{
			"sublist3r":   "wildcard/subdomain-scraping/sublist3r",
			"assetfinder": "wildcard/subdomain-scraping/assetfinder",
			"ctl":         "wildcard/subdomain-scraping/ctl",
			"subfinder":   "wildcard/subdomain-scraping/subfinder",
			"gau":         "wildcard/subdomain-scraping/gau",
		}
	case "wildcard/brute-force":
		m.kind = AssetKindSubdomains
		m.tools = []string{"shuffledns", "shuffledns_custom"}
		m.stepKeyByTool = map[string]string{
			"shuffledns":        "wildcard/brute-force/shuffledns",
			"shuffledns_custom": "wildcard/brute-force/cewl",
		}
	case "wildcard/javascript-discovery":
		m.kind = AssetKindSubdomains
		m.tools = []string{"gospider", "subdomainizer"}
		m.stepKeyByTool = map[string]string{
			"gospider":      "wildcard/javascript-discovery/gospider",
			"subdomainizer": "wildcard/javascript-discovery/subdomainizer",
		}
	case "wildcard/consolidate-round-1", "wildcard/consolidate-round-2", "wildcard/consolidate-round-3":
		m.kind = AssetKindWebServers
		m.isConsolidate = true
		m.tools = []string{"httpx"}
		m.stepKeyByTool = map[string]string{
			"httpx": wf + "/" + section + "/httpx",
		}
		m.consolidateSK = wf + "/" + section + "/consolidate"
	}
	return m
}

func resolveLessonAssetMapping(ctx context.Context, targetID, targetType, section string) (*lessonAssetMapping, error) {
	wf := strings.ToLower(strings.TrimSpace(targetType))
	m := builtinLessonAssetMapping(wf, section)

	// Augment with custom tools on this built-in section OR resolve a custom workflow step.
	var wfID *string
	_ = dbPool.QueryRow(ctx, `SELECT workflow_id::text FROM scope_targets WHERE id = $1::uuid`, targetID).Scan(&wfID)
	if wfID != nil && *wfID != "" {
		var rawSteps []byte
		if err := dbPool.QueryRow(ctx, `SELECT steps FROM custom_workflows WHERE id = $1::uuid`, *wfID).Scan(&rawSteps); err == nil {
			var steps []CustomWorkflowStep
			if json.Unmarshal(rawSteps, &steps) == nil {
				toolsMap, _ := loadAllCustomToolsMap(ctx, dbPool)
				for _, st := range steps {
					if st.ID != section {
						continue
					}
					var refs []CustomStepToolRef
					isCustom := strings.EqualFold(st.Kind, "custom")
					if isCustom {
						refs = st.Tools
					} else {
						refs = st.OwnTools
					}
					for _, ref := range refs {
						rec, ok := toolsMap[ref.ToolID]
						if !ok {
							continue
						}
						givesKind := customGivesToAssetKind(rec.Spec.Gives)
						if givesKind == "" {
							continue
						}
						if m.kind == "" {
							m.kind = givesKind
						}
						if m.kind == givesKind {
							tk := "own:" + rec.Slug
							m.tools = append(m.tools, tk)
							if isCustom {
								m.stepKeyByTool[tk] = "custom/" + *wfID + "/" + st.ID + "/" + rec.Slug
							} else {
								m.stepKeyByTool[tk] = wf + "/" + st.ID + "/own-" + rec.Slug
							}
						}
					}
				}
			}
		}
	}

	return m, nil
}

func customGivesToAssetKind(gives string) string {
	switch strings.ToLower(strings.TrimSpace(gives)) {
	case "network_ranges":
		return AssetKindNetworkRanges
	case "root_domains":
		return AssetKindRootDomains
	case "subdomains":
		return AssetKindSubdomains
	case "live_web_servers":
		return AssetKindWebServers
	default:
		return ""
	}
}

// HandleGetScopeTargetAssetChanges serves GET /scopetarget/{id}/asset-changes?section=...
// Evaluates live collected results against the 24h-compared snapshot WITHOUT writing a snapshot.
func HandleGetScopeTargetAssetChanges(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	scopeTargetID := mux.Vars(r)["id"]
	section := strings.TrimSpace(r.URL.Query().Get("section"))
	if section == "" || !validAssetSectionSlugRe.MatchString(section) {
		http.Error(w, "Invalid section parameter", http.StatusBadRequest)
		return
	}

	var targetType string
	if err := dbPool.QueryRow(ctx, `SELECT type FROM scope_targets WHERE id = $1::uuid`, scopeTargetID).Scan(&targetType); err != nil {
		http.Error(w, "Scope target not found", http.StatusNotFound)
		return
	}

	mapping, err := resolveLessonAssetMapping(ctx, scopeTargetID, targetType, section)
	if err != nil {
		http.Error(w, "Failed to resolve lesson section", http.StatusInternalServerError)
		return
	}
	if mapping.kind == "" {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(assetChangesResponse{
			Kind:  nil,
			Items: []assetChangeItemJSON{},
			Steps: map[string]assetStepChangeJSON{},
		})
		return
	}

	resp, err := computeAssetChangesForMapping(ctx, scopeTargetID, targetType, mapping)
	if err != nil {
		http.Error(w, "Failed to compute asset changes", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(resp)
}

func computeAssetChangesForMapping(
	ctx context.Context,
	scopeTargetID, targetType string,
	mapping *lessonAssetMapping,
) (*assetChangesResponse, error) {
	kind := mapping.kind
	resp := &assetChangesResponse{
		Kind:  &kind,
		Items: []assetChangeItemJSON{},
		Steps: map[string]assetStepChangeJSON{},
	}

	// Collect current state (without writing) for this kind.
	var curSources map[string][]string
	var curLabels map[string]string
	var latestToolAt time.Time
	var toolRunAt map[string]time.Time
	var err error

	switch kind {
	case AssetKindSubdomains:
		curSources, latestToolAt, _, toolRunAt, err = CollectSubdomainsWithSources(ctx, dbPool, scopeTargetID)
	case AssetKindRootDomains:
		curSources, latestToolAt, toolRunAt, err = CollectCompanyRootDomainsWithSources(ctx, dbPool, scopeTargetID)
	case AssetKindNetworkRanges:
		_, curSources, latestToolAt, toolRunAt, err = CollectNetworkRangesWithSources(ctx, dbPool, scopeTargetID)
	case AssetKindWebServers:
		entries, lt, cerr := collectWebServerSnapshotEntries(ctx, scopeTargetID, targetType)
		err = cerr
		latestToolAt = lt
		curSources = make(map[string][]string, len(entries))
		curLabels = make(map[string]string, len(entries))
		toolRunAt = map[string]time.Time{}
		for _, e := range entries {
			curSources[e.Item] = e.FoundBy
			curLabels[e.Item] = e.Label
		}
		if !lt.IsZero() {
			if strings.EqualFold(targetType, "Company") {
				toolRunAt["ip_port_scan"] = lt
			} else {
				toolRunAt["httpx"] = lt
			}
		}
	}
	if err != nil {
		return nil, err
	}

	snaps, err := loadSnapshotsForTargetKind(ctx, scopeTargetID, kind)
	if err != nil {
		return nil, err
	}

	// For Wildcard consolidate-round-1..3, also compute subdomain changes for the Consolidate step.
	if strings.HasPrefix(mapping.consolidateSK, "wildcard/consolidate-round-") {
		subMap := &lessonAssetMapping{
			kind:          AssetKindSubdomains,
			isConsolidate: true,
			stepKeyByTool: map[string]string{},
		}
		if subResp, serr := computeAssetChangesForMapping(ctx, scopeTargetID, targetType, subMap); serr == nil && (subResp.New > 0 || subResp.Back > 0) {
			resp.Steps[mapping.consolidateSK] = assetStepChangeJSON{New: subResp.New, Back: subResp.Back}
		}
	}

	if len(snaps) == 0 {
		return resp, nil
	}

	newestSnap := snaps[len(snaps)-1]
	newestTime := newestSnap.TakenAt
	resp.Newest = &newestTime

	// Did any tool finish AFTER newestSnap.TakenAt? If so, evaluate as a virtual snapshot at
	// latestToolAt (pre-Consolidate preview); otherwise use newestSnap itself.
	hasUnmergedRun := !latestToolAt.IsZero() && latestToolAt.UTC().After(newestSnap.TakenAt.UTC())
	resp.Merged = !hasUnmergedRun

	var comparedSnap *AssetSnapshot
	if hasUnmergedRun {
		comparedSnap = ComparedSnapshotForTime(snaps, latestToolAt.UTC())
	} else if idx := ComparedSnapshotIndex(snaps, len(snaps)-1); idx >= 0 {
		cp := snaps[idx]
		comparedSnap = &cp
	}
	if comparedSnap == nil {
		return resp, nil
	}
	cmpTime := comparedSnap.TakenAt
	resp.ComparedWith = &cmpTime
	comparedNum := comparedSnap.Number

	// Load compact history summary for this (target, kind) to classify every item against comparedNum.
	// Note: for virtual pre-Consolidate evaluation, we compare curSources against history up to newestSnap;
	// for merged evaluation, we use the stored stays directly.
	timeByNo := make(map[int]time.Time, len(snaps))
	for _, s := range snaps {
		timeByNo[s.Number] = s.TakenAt
	}

	// Query compact per-item summary from asset_history in SQL.
	// found_by goes through text: ARRAY_AGG of arrays makes one array with two dimensions, and [1] of that is NULL.
	type histInfo struct {
		label         string
		minFrom       int
		maxTo         int
		isNow         bool
		inCmp         bool
		hadUnremClose bool
		hadRemClose   bool
		lastRemAt     *time.Time
		lastClosedTo  int
		foundBy       []string
	}
	histByItem := make(map[string]histInfo)
	hRows, err := dbPool.Query(ctx, `
		SELECT item,
		       (ARRAY_AGG(label ORDER BY from_number DESC))[1] AS label,
		       MIN(from_number) AS min_from,
		       COALESCE(MAX(to_number) FILTER (WHERE to_number IS NOT NULL), 0) AS max_to,
		       BOOL_OR(to_number IS NULL) AS is_now,
		       BOOL_OR(from_number <= $3::int AND (to_number IS NULL OR (to_number >= $3::int AND removed_at IS NULL))) AS in_cmp,
		       BOOL_OR(to_number IS NOT NULL AND removed_at IS NULL) AS had_unrem_close,
		       BOOL_OR(to_number IS NOT NULL AND removed_at IS NOT NULL) AS had_rem_close,
		       MAX(removed_at) AS last_rem_at,
		       COALESCE(MAX(to_number) FILTER (WHERE to_number IS NOT NULL AND to_number < $4::int), COALESCE(MAX(to_number) FILTER (WHERE to_number IS NOT NULL), 0)) AS last_closed_to,
		       (ARRAY_AGG(found_by::text ORDER BY from_number DESC))[1]::text[] AS latest_found_by
		  FROM asset_history
		 WHERE scope_target_id = $1::uuid AND kind = $2
		 GROUP BY item`,
		scopeTargetID, kind, comparedNum, newestSnap.Number+1)
	if err != nil {
		return nil, err
	}
	for hRows.Next() {
		var item string
		var hi histInfo
		if serr := hRows.Scan(&item, &hi.label, &hi.minFrom, &hi.maxTo, &hi.isNow, &hi.inCmp, &hi.hadUnremClose, &hi.hadRemClose, &hi.lastRemAt, &hi.lastClosedTo, &hi.foundBy); serr == nil {
			histByItem[item] = hi
		}
	}
	hRows.Close()

	lessonToolSet := make(map[string]bool, len(mapping.tools))
	for _, t := range mapping.tools {
		lessonToolSet[t] = true
	}

	// Build evaluated item map: when merged, use stored active stays; when unmerged, use live curSources.
	evalItems := make(map[string][]string)
	if resp.Merged {
		for item, hi := range histByItem {
			if hi.isNow {
				evalItems[item] = sortedUniqueStrings(hi.foundBy)
			}
		}
	} else {
		for item, srcs := range curSources {
			evalItems[item] = sortedUniqueStrings(srcs)
		}
	}

	// Determine which lesson tools ran after comparedSnap.TakenAt, and whether all previously-run
	// tools in this lesson have run again.
	ranAfterCmp := map[string]bool{}
	anyLessonRanAfterCmp := false
	allPrevRanAgain := true
	prevRanCount := 0
	for _, tk := range mapping.tools {
		runAt, ok := toolRunAt[tk]
		if !ok || runAt.IsZero() {
			continue
		}
		if runAt.After(comparedSnap.TakenAt) {
			ranAfterCmp[tk] = true
			anyLessonRanAfterCmp = true
		} else {
			prevRanCount++
			allPrevRanAgain = false
		}
	}
	resp.AllRan = anyLessonRanAfterCmp && (prevRanCount == 0 || allPrevRanAgain)
	if mapping.isConsolidate && len(mapping.tools) == 0 {
		resp.AllRan = true
	}

	// Classify every item in evalItems (new/back) and count gone items (in comparedSnap, absent in evalItems).
	// Pre-seed stepCounts for every lesson tool that ran after comparedSnap so tools that found
	// nothing new still appear in steps with {new: 0, back: 0} ("Nothing new" on the UI row).
	var foundChangeItems []assetChangeItemJSON
	stepCounts := map[string]*assetStepChangeJSON{}
	for _, s := range mapping.tools {
		if ranAfterCmp[s] {
			if sk := mapping.stepKeyByTool[s]; sk != "" {
				stepCounts[sk] = &assetStepChangeJSON{}
			}
		}
	}
	for item, srcs := range evalItems {
		hi, seenBefore := histByItem[item]
		var tag string
		var goneSince *time.Time
		var removedAt *time.Time

		if !seenBefore {
			tag = "new"
		} else if hi.minFrom > comparedNum {
			tag = "new"
		} else if !hi.inCmp || (hi.hadRemClose && !hi.inCmp) {
			tag = "back"
			if hi.lastRemAt != nil {
				cp := *hi.lastRemAt
				removedAt = &cp
			} else if hi.lastClosedTo > 0 {
				if gt := nextSnapshotTimeAfter(snaps, hi.lastClosedTo); gt != nil {
					goneSince = gt
				} else if t, ok := timeByNo[hi.lastClosedTo]; ok {
					cp := t
					goneSince = &cp
				}
			}
		}
		if tag == "" {
			continue
		}

		// Check if this item belongs to this lesson (all items on Consolidate lessons, or found by a lesson tool).
		matchedLesson := mapping.isConsolidate
		var lessonMatchedSrcs []string
		for _, s := range srcs {
			if lessonToolSet[s] {
				matchedLesson = true
				lessonMatchedSrcs = append(lessonMatchedSrcs, s)
			}
		}
		if !matchedLesson {
			continue
		}

		if tag == "new" {
			resp.New++
		} else {
			resp.Back++
		}

		// Attribute per-step counts ONLY for tools that ran after comparedSnap.TakenAt.
		for _, s := range lessonMatchedSrcs {
			if !ranAfterCmp[s] {
				continue
			}
			sk := mapping.stepKeyByTool[s]
			if sk == "" {
				continue
			}
			sc := stepCounts[sk]
			if sc == nil {
				sc = &assetStepChangeJSON{}
				stepCounts[sk] = sc
			}
			if tag == "new" {
				sc.New++
			} else {
				sc.Back++
			}
		}

		lbl := item
		if curLabels != nil && curLabels[item] != "" {
			lbl = curLabels[item]
		} else if hi.label != "" {
			lbl = hi.label
		}
		fb := srcs
		if !mapping.isConsolidate && len(lessonMatchedSrcs) > 0 {
			fb = lessonMatchedSrcs
		}
		foundChangeItems = append(foundChangeItems, assetChangeItemJSON{
			Item:      item,
			Label:     lbl,
			Tag:       tag,
			FoundBy:   fb,
			GoneSince: goneSince,
			RemovedAt: removedAt,
		})
	}

	// Count items that were present in comparedSnap (or later before disappearing) and are absent from evalItems.
	for item, hi := range histByItem {
		if _, presentNow := evalItems[item]; presentNow {
			continue
		}
		// Never count manually removed items as gone.
		if !hi.isNow && !hi.hadUnremClose {
			continue
		}
		if hi.inCmp || hi.maxTo >= comparedNum || hi.isNow {
			resp.Gone++
		}
	}

	// Sort items: New first, then Back, then by item name, capped at 200.
	sort.Slice(foundChangeItems, func(i, j int) bool {
		if foundChangeItems[i].Tag != foundChangeItems[j].Tag {
			return foundChangeItems[i].Tag == "new"
		}
		return foundChangeItems[i].Item < foundChangeItems[j].Item
	})
	if len(foundChangeItems) > 200 {
		foundChangeItems = foundChangeItems[:200]
	}
	resp.Items = foundChangeItems

	for sk, sc := range stepCounts {
		resp.Steps[sk] = *sc
	}
	if mapping.isConsolidate && mapping.consolidateSK != "" && !strings.HasPrefix(mapping.consolidateSK, "wildcard/consolidate-round-") {
		if resp.New > 0 || resp.Back > 0 {
			resp.Steps[mapping.consolidateSK] = assetStepChangeJSON{New: resp.New, Back: resp.Back}
		}
	}

	return resp, nil
}
