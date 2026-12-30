package utils

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"sort"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

const (
	AssetKindNetworkRanges = "network_ranges"
	AssetKindRootDomains   = "root_domains"
	AssetKindSubdomains    = "subdomains"
	AssetKindWebServers    = "web_servers"

	// Scans with less than this between them belong to one session of work, such as the steps of one evening.
	assetSessionGap = 8 * time.Hour
)

// ValidAssetKind reports whether kind is one of the four tracked asset lists.
func ValidAssetKind(kind string) bool {
	switch kind {
	case AssetKindNetworkRanges, AssetKindRootDomains, AssetKindSubdomains, AssetKindWebServers:
		return true
	default:
		return false
	}
}

// LatestIPPortScanFilter matches rows from the newest finished ip_port_scan ('success' or
// 'completed') and any later scan (such as a stopped or errored one that added servers without
// taking any away). When no scan has finished yet, it matches all scans for that target.
func LatestIPPortScanFilter(alias string) string {
	return fmt.Sprintf(
		"%s.created_at >= COALESCE((SELECT MAX(n.created_at) FROM ip_port_scans n WHERE n.scope_target_id = %s.scope_target_id AND n.status IN ('success', 'completed')), '-infinity'::timestamp)",
		alias, alias,
	)
}

// LatestFinishedScanFilter matches only the single newest finished scan ('success' or 'completed')
// in table for the same scope_target_id.
func LatestFinishedScanFilter(table, alias string) string {
	return fmt.Sprintf(
		"%s.scan_id = (SELECT n.scan_id FROM %s n WHERE n.scope_target_id = %s.scope_target_id AND n.status IN ('success', 'completed') ORDER BY n.created_at DESC, n.scan_id DESC LIMIT 1)",
		alias, table, alias,
	)
}

// AssetSnapshot is one row from asset_snapshots.
type AssetSnapshot struct {
	ScopeTargetID string
	Kind          string
	Number        int
	TakenAt       time.Time
	Total         int
}

// AssetSnapshotEntry is one item passed to RecordAssetSnapshotTx.
type AssetSnapshotEntry struct {
	Item    string
	Label   string
	FoundBy []string
}

// AssetStay is one row from asset_history.
type AssetStay struct {
	ScopeTargetID string
	Kind          string
	Item          string
	Label         string
	FromNumber    int
	ToNumber      *int
	FoundBy       []string
	RemovedAt     *time.Time
}

// TargetAssetChanges summarizes current new and returned asset counts on a target.
type TargetAssetChanges struct {
	New  int `json:"new"`
	Back int `json:"back"`
}

// CanonicalAssetKey returns the canonical history key for an item in kind.
func CanonicalAssetKey(kind, raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	switch kind {
	case AssetKindNetworkRanges:
		if _, ipNet, err := net.ParseCIDR(raw); err == nil && ipNet != nil {
			return ipNet.String()
		}
		return strings.ToLower(raw)
	case AssetKindRootDomains:
		return strings.ToLower(strings.TrimPrefix(raw, "*."))
	case AssetKindSubdomains:
		return strings.ToLower(raw)
	case AssetKindWebServers:
		return NormalizeNestedItemKey("URL", raw)
	default:
		return strings.ToLower(raw)
	}
}

func sortedUniqueStrings(in []string) []string {
	if len(in) == 0 {
		return []string{}
	}
	seen := make(map[string]bool, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		s = strings.TrimSpace(s)
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}

func stringSlicesEqual(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// previousSessionIndex returns the last snapshot of the session before the one that a scan at time at
// belongs to, looking at snaps[0..last]. It returns -1 when there is no earlier session, or when no
// earlier session found anything: the first scan that finds something is the starting point, so nothing
// in it is new.
func previousSessionIndex(snaps []AssetSnapshot, last int, at time.Time) int {
	later := at
	for j := last; j >= 0; j-- {
		if later.Sub(snaps[j].TakenAt) >= assetSessionGap {
			for k := j; k >= 0; k-- {
				if snaps[k].Total > 0 {
					return j
				}
			}
			return -1
		}
		later = snaps[j].TakenAt
	}
	return -1
}

// ComparedSnapshotIndex returns the index in chronological snaps (ordered by number ASC) that refIdx is
// compared against: the last snapshot of the previous session, or -1 when there is nothing to compare with.
func ComparedSnapshotIndex(snaps []AssetSnapshot, refIdx int) int {
	if refIdx <= 0 || refIdx >= len(snaps) {
		return -1
	}
	return previousSessionIndex(snaps, refIdx-1, snaps[refIdx].TakenAt)
}

// ComparedSnapshotForTime returns the snapshot that a tool run at virtualTime, whose finds aren't
// consolidated yet, is compared against. Same rule as ComparedSnapshotIndex.
func ComparedSnapshotForTime(snaps []AssetSnapshot, virtualTime time.Time) *AssetSnapshot {
	idx := previousSessionIndex(snaps, len(snaps)-1, virtualTime)
	if idx < 0 {
		return nil
	}
	cp := snaps[idx]
	return &cp
}

// BuildSnapshotChain walks backward from the newest snapshot through each compared snapshot, so it has
// one entry per session, and returns the chain in chronological order.
func BuildSnapshotChain(snaps []AssetSnapshot) []AssetSnapshot {
	if len(snaps) == 0 {
		return nil
	}
	indices := make([]int, 0, len(snaps))
	cur := len(snaps) - 1
	for cur >= 0 {
		indices = append(indices, cur)
		if cur == 0 {
			break
		}
		prev := ComparedSnapshotIndex(snaps, cur)
		if prev < 0 || prev >= cur {
			break
		}
		cur = prev
	}
	out := make([]AssetSnapshot, len(indices))
	for i := range indices {
		out[i] = snaps[indices[len(indices)-1-i]]
	}
	return out
}

// RecordAssetSnapshotTx records a new snapshot and updates asset_history stays inside tx.
// If a previous snapshot exists, no tool finished after prev.TakenAt, and the item keys are
// identical, it is a no-op so clicking Consolidate twice does not create duplicate snapshots.
func RecordAssetSnapshotTx(
	ctx context.Context,
	tx pgx.Tx,
	scopeTargetID string,
	kind string,
	entries []AssetSnapshotEntry,
	takenAt time.Time,
	latestToolAt time.Time,
) (int, bool, error) {
	if !ValidAssetKind(kind) {
		return 0, false, fmt.Errorf("invalid asset kind: %s", kind)
	}
	if takenAt.IsZero() {
		takenAt = time.Now().UTC()
	} else {
		takenAt = takenAt.UTC()
	}

	// Lock per target and list so concurrent requests cannot race on snapshot numbers.
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext('asset_snapshot:' || $1 || ':' || $2))`, scopeTargetID, kind); err != nil {
		return 0, false, fmt.Errorf("lock asset snapshot: %w", err)
	}

	// Deduplicate current entries by canonical key and merge sources.
	curByKey := make(map[string]AssetSnapshotEntry, len(entries))
	for _, e := range entries {
		key := CanonicalAssetKey(kind, e.Item)
		if key == "" {
			continue
		}
		lbl := strings.TrimSpace(e.Label)
		if lbl == "" {
			lbl = key
		}
		if prev, ok := curByKey[key]; ok {
			merged := append(append([]string{}, prev.FoundBy...), e.FoundBy...)
			prev.FoundBy = sortedUniqueStrings(merged)
			if prev.Label == "" {
				prev.Label = lbl
			}
			curByKey[key] = prev
		} else {
			curByKey[key] = AssetSnapshotEntry{
				Item:    key,
				Label:   lbl,
				FoundBy: sortedUniqueStrings(e.FoundBy),
			}
		}
	}

	var prevNumber int
	var prevTakenAt time.Time
	err := tx.QueryRow(ctx, `
		SELECT number, taken_at
		  FROM asset_snapshots
		 WHERE scope_target_id = $1::uuid AND kind = $2
		 ORDER BY number DESC
		 LIMIT 1`, scopeTargetID, kind).Scan(&prevNumber, &prevTakenAt)
	if err != nil && err != pgx.ErrNoRows {
		return 0, false, fmt.Errorf("read latest snapshot: %w", err)
	}

	// Load currently active stays (to_number IS NULL).
	activeByKey := make(map[string]AssetStay)
	rows, err := tx.Query(ctx, `
		SELECT item, label, from_number, found_by
		  FROM asset_history
		 WHERE scope_target_id = $1::uuid AND kind = $2 AND to_number IS NULL`, scopeTargetID, kind)
	if err != nil {
		return 0, false, fmt.Errorf("read active asset_history: %w", err)
	}
	for rows.Next() {
		var st AssetStay
		if serr := rows.Scan(&st.Item, &st.Label, &st.FromNumber, &st.FoundBy); serr != nil {
			rows.Close()
			return 0, false, fmt.Errorf("scan active asset_history: %w", serr)
		}
		st.FoundBy = sortedUniqueStrings(st.FoundBy)
		activeByKey[st.Item] = st
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, false, err
	}

	// Compute diffs.
	sameSet := len(curByKey) == len(activeByKey)
	if sameSet {
		for k := range curByKey {
			if _, ok := activeByKey[k]; !ok {
				sameSet = false
				break
			}
		}
	}

	// Skip taking a duplicate snapshot when no tool finished since the last snapshot and the list
	// has not changed (for example, clicking Consolidate twice in a row).
	if prevNumber > 0 && sameSet && (latestToolAt.IsZero() || !latestToolAt.UTC().After(prevTakenAt.UTC())) {
		return prevNumber, false, nil
	}

	// Ensure takenAt is strictly >= prevTakenAt for monotonic snapshot timestamps.
	if prevNumber > 0 && takenAt.Before(prevTakenAt) {
		takenAt = prevTakenAt
	}

	nextNum := prevNumber + 1
	if _, err := tx.Exec(ctx, `
		INSERT INTO asset_snapshots (scope_target_id, kind, number, taken_at, total)
		VALUES ($1::uuid, $2, $3, $4, $5)`,
		scopeTargetID, kind, nextNum, takenAt, len(curByKey)); err != nil {
		return 0, false, fmt.Errorf("insert asset_snapshot: %w", err)
	}

	var closingItems []string
	for k := range activeByKey {
		if _, still := curByKey[k]; !still {
			closingItems = append(closingItems, k)
		}
	}
	if len(closingItems) > 0 && prevNumber > 0 {
		if _, err := tx.Exec(ctx, `
			UPDATE asset_history
			   SET to_number = $3
			 WHERE scope_target_id = $1::uuid
			   AND kind = $2
			   AND to_number IS NULL
			   AND item = ANY($4::text[])`,
			scopeTargetID, kind, prevNumber, closingItems); err != nil {
			return 0, false, fmt.Errorf("close missing asset_history rows: %w", err)
		}
	}

	// Bulk insert newly arriving stays and update existing stays whose found_by or label changed.
	// Encode found_by with ASCII unit separator (0x1f) so PostgreSQL parses it via string_to_array
	// without per-row JSONB correlated subqueries at 50k+ scale.
	var newItems, newLabels, newFoundByPacked []string
	var updItems, updLabels, updFoundByPacked []string
	var updFromNums []int

	for k, cur := range curByKey {
		if prev, exists := activeByKey[k]; !exists {
			newItems = append(newItems, k)
			newLabels = append(newLabels, cur.Label)
			newFoundByPacked = append(newFoundByPacked, strings.Join(cur.FoundBy, "\x1f"))
		} else if !stringSlicesEqual(prev.FoundBy, cur.FoundBy) || prev.Label != cur.Label {
			updItems = append(updItems, k)
			updLabels = append(updLabels, cur.Label)
			updFoundByPacked = append(updFoundByPacked, strings.Join(cur.FoundBy, "\x1f"))
			updFromNums = append(updFromNums, prev.FromNumber)
		}
	}

	if len(newItems) > 0 {
		if _, err := tx.Exec(ctx, `
			INSERT INTO asset_history (scope_target_id, kind, item, label, from_number, to_number, found_by)
			SELECT $1::uuid, $2, u.item, u.label, $3, NULL,
			       CASE WHEN u.fb = '' THEN '{}'::text[] ELSE string_to_array(u.fb, chr(31)) END
			  FROM unnest($4::text[], $5::text[], $6::text[]) AS u(item, label, fb)
			ON CONFLICT (scope_target_id, kind, item, from_number) DO UPDATE
			   SET label = EXCLUDED.label,
			       found_by = EXCLUDED.found_by,
			       to_number = NULL,
			       removed_at = NULL`,
			scopeTargetID, kind, nextNum, newItems, newLabels, newFoundByPacked); err != nil {
			return 0, false, fmt.Errorf("insert new asset_history rows: %w", err)
		}
	}

	if len(updItems) > 0 {
		if _, err := tx.Exec(ctx, `
			UPDATE asset_history h
			   SET label = u.label,
			       found_by = CASE WHEN u.fb = '' THEN '{}'::text[] ELSE string_to_array(u.fb, chr(31)) END
			  FROM unnest($3::text[], $4::text[], $5::text[], $6::int[]) AS u(item, label, fb, from_num)
			 WHERE h.scope_target_id = $1::uuid
			   AND h.kind = $2
			   AND h.item = u.item
			   AND h.from_number = u.from_num`,
			scopeTargetID, kind, updItems, updLabels, updFoundByPacked, updFromNums); err != nil {
			return 0, false, fmt.Errorf("update active asset_history rows: %w", err)
		}
	}

	return nextNum, true, nil
}

// MarkAssetHistoryRemovedTx closes active stays for manually trimmed items with removed_at = NOW(),
// so they do not appear under Gone and are tagged Back (never New) if a later scan finds them again.
func MarkAssetHistoryRemovedTx(ctx context.Context, tx pgx.Tx, scopeTargetID, kind string, rawKeys []string) error {
	if !ValidAssetKind(kind) || len(rawKeys) == 0 {
		return nil
	}
	keys := make([]string, 0, len(rawKeys))
	seen := make(map[string]bool, len(rawKeys))
	for _, rk := range rawKeys {
		k := CanonicalAssetKey(kind, rk)
		if k == "" || seen[k] {
			continue
		}
		seen[k] = true
		keys = append(keys, k)
	}
	if len(keys) == 0 {
		return nil
	}
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext('asset_snapshot:' || $1 || ':' || $2))`, scopeTargetID, kind); err != nil {
		return err
	}
	var latestNum int
	_ = tx.QueryRow(ctx, `
		SELECT COALESCE(MAX(number), 0)
		  FROM asset_snapshots
		 WHERE scope_target_id = $1::uuid AND kind = $2`, scopeTargetID, kind).Scan(&latestNum)

	_, err := tx.Exec(ctx, `
		UPDATE asset_history
		   SET to_number = GREATEST(from_number, $3),
		       removed_at = NOW()
		 WHERE scope_target_id = $1::uuid
		   AND kind = $2
		   AND to_number IS NULL
		   AND item = ANY($4::text[])`,
		scopeTargetID, kind, latestNum, keys)
	return err
}

// MarkAssetHistoryRemoved runs MarkAssetHistoryRemovedTx in its own transaction.
func MarkAssetHistoryRemoved(ctx context.Context, scopeTargetID, kind string, rawKeys []string) error {
	if len(rawKeys) == 0 || dbPool == nil {
		return nil
	}
	tx, err := dbPool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	if err := MarkAssetHistoryRemovedTx(ctx, tx, scopeTargetID, kind, rawKeys); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// collectWebServerSnapshotEntries gathers current live web servers for a Company or Wildcard target
// matching collectParentCandidates(..., "URL"), preserving found-at IP keys for named servers.
func collectWebServerSnapshotEntries(ctx context.Context, scopeTargetID, targetType string) ([]AssetSnapshotEntry, time.Time, error) {
	candidates, err := collectParentCandidates(ctx, scopeTargetID, targetType, "URL")
	if err != nil {
		return nil, time.Time{}, err
	}

	// Map any server tested under its DNS hostname back to its discovered IP key.
	idMap, _ := loadServerIdentities(ctx, []string{scopeTargetID}, true)
	foundAt := keysByName(idMap[scopeTargetID])

	sourceName := "httpx"
	var latestToolAt time.Time
	customSources := map[string][]string{}
	if strings.EqualFold(targetType, "Company") {
		sourceName = "ip_port_scan"
		var ts *time.Time
		_ = dbPool.QueryRow(ctx, `
			SELECT MAX(COALESCE(finished_at, created_at AT TIME ZONE 'UTC'))
			  FROM ip_port_scans
			 WHERE scope_target_id = $1::uuid AND status IN ('success', 'completed')`, scopeTargetID).Scan(&ts)
		if ts != nil {
			latestToolAt = ts.UTC()
		}
	} else {
		var ts *time.Time
		_ = dbPool.QueryRow(ctx, `
			SELECT MAX(COALESCE(finished_at, created_at AT TIME ZONE 'UTC'))
			  FROM httpx_scans
			 WHERE scope_target_id = $1::uuid AND status IN ('success', 'completed')`, scopeTargetID).Scan(&ts)
		if ts != nil {
			latestToolAt = ts.UTC()
		}
		// Include custom tools that gave live_web_servers on this wildcard target.
		cRows, cerr := dbPool.Query(ctx, `
			SELECT r.tool_slug, i.value, r.ended_at
			  FROM custom_tool_items i
			  JOIN (
				SELECT DISTINCT ON (tool_slug) scan_id, tool_slug, COALESCE(finished_at, created_at) AS ended_at
				  FROM custom_tool_runs
				 WHERE scope_target_id = $1::uuid
				   AND gives = 'live_web_servers'
				   AND status IN ('success', 'partial')
				 ORDER BY tool_slug, created_at DESC
			  ) r ON i.scan_id = r.scan_id`, scopeTargetID)
		if cerr == nil {
			defer cRows.Close()
			for cRows.Next() {
				var slug, val string
				var cat time.Time
				if cRows.Scan(&slug, &val, &cat) == nil {
					k := CanonicalAssetKey(AssetKindWebServers, val)
					if k != "" {
						customSources[k] = append(customSources[k], "own:"+slug)
					}
					if cat.After(latestToolAt) {
						latestToolAt = cat.UTC()
					}
				}
			}
		}
	}

	// For Wildcard, determine which URLs came from latest httpx so own-tool-only servers get own:<slug>.
	httpxSet := map[string]bool{}
	if strings.EqualFold(targetType, "Wildcard") {
		if live, lerr := LatestLiveWebServers(ctx, scopeTargetID); lerr == nil {
			for _, u := range live {
				if k := CanonicalAssetKey(AssetKindWebServers, u); k != "" {
					httpxSet[k] = true
				}
			}
		}
	}

	entries := make([]AssetSnapshotEntry, 0, len(candidates))
	for _, u := range candidates {
		key := CanonicalAssetKey(AssetKindWebServers, u)
		if key == "" {
			continue
		}
		if fk, ok := foundAt[key]; ok {
			key = fk
		}
		var srcs []string
		if strings.EqualFold(targetType, "Company") {
			srcs = []string{sourceName}
		} else {
			if httpxSet[key] || len(customSources[key]) == 0 {
				srcs = append(srcs, "httpx")
			}
			srcs = append(srcs, customSources[key]...)
		}
		entries = append(entries, AssetSnapshotEntry{
			Item:    key,
			Label:   u,
			FoundBy: sortedUniqueStrings(srcs),
		})
	}
	return entries, latestToolAt, nil
}

// RecordWebServersSnapshot takes a web_servers snapshot for a Company or Wildcard target.
func RecordWebServersSnapshot(ctx context.Context, scopeTargetID, targetType string, takenAt time.Time) error {
	if dbPool == nil {
		return nil
	}
	if targetType == "" {
		if err := dbPool.QueryRow(ctx, `SELECT type FROM scope_targets WHERE id = $1::uuid`, scopeTargetID).Scan(&targetType); err != nil {
			return err
		}
	}
	if !strings.EqualFold(targetType, "Company") && !strings.EqualFold(targetType, "Wildcard") {
		return nil
	}
	entries, latestToolAt, err := collectWebServerSnapshotEntries(ctx, scopeTargetID, targetType)
	if err != nil {
		return err
	}
	if takenAt.IsZero() {
		takenAt = time.Now().UTC()
	}
	tx, err := dbPool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	if _, _, err := RecordAssetSnapshotTx(ctx, tx, scopeTargetID, AssetKindWebServers, entries, takenAt, latestToolAt); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// ---------------------------------------------------------------------------
// Batched history loader for GET /progress and GET /children (O(1) queries)
// ---------------------------------------------------------------------------

type assetItemHistSummary struct {
	Item          string
	Label         string
	Tag           string // "", "new", "back", "gone"
	Gone          bool
	GoneSinceLast bool
	EverSeen      bool
	Removed       bool
	FirstFound    *time.Time
	LastFound     *time.Time
	RemovedAt     *time.Time
	GoneSince     *time.Time
	FoundBy       []string
}

type assetListHistData struct {
	Snaps        []AssetSnapshot
	Chain        []AssetSnapshot
	NewestNum    int
	ComparedNum  int
	SnapTimeByNo map[int]time.Time
	Items        map[string]*assetItemHistSummary
	NewCount     int
	BackCount    int
	GoneCount    int
}

type assetProgressBatch struct {
	ByTargetKind map[string]*assetListHistData // targetID + "|" + kind
}

// LoadAssetProgressBatch loads snapshot metadata and item-level stays for all targetIDs in
// two grouped SQL queries regardless of how many targets exist (1, 50, or 500).
func LoadAssetProgressBatch(ctx context.Context, targetIDs []string) (*assetProgressBatch, error) {
	b := &assetProgressBatch{
		ByTargetKind: make(map[string]*assetListHistData),
	}
	if len(targetIDs) == 0 || dbPool == nil {
		return b, nil
	}

	observeProgressQuery("asset_snapshots")
	sRows, err := dbPool.Query(ctx, `
		SELECT scope_target_id::text, kind, number, taken_at, total
		  FROM asset_snapshots
		 WHERE scope_target_id = ANY($1::uuid[])
		 ORDER BY scope_target_id, kind, number ASC`, targetIDs)
	if err != nil {
		return nil, err
	}
	for sRows.Next() {
		var s AssetSnapshot
		if serr := sRows.Scan(&s.ScopeTargetID, &s.Kind, &s.Number, &s.TakenAt, &s.Total); serr != nil {
			sRows.Close()
			return nil, serr
		}
		k := s.ScopeTargetID + "|" + s.Kind
		ld := b.ByTargetKind[k]
		if ld == nil {
			ld = &assetListHistData{
				SnapTimeByNo: make(map[int]time.Time),
				Items:        make(map[string]*assetItemHistSummary),
			}
			b.ByTargetKind[k] = ld
		}
		ld.Snaps = append(ld.Snaps, s)
		ld.SnapTimeByNo[s.Number] = s.TakenAt
	}
	sRows.Close()
	if err := sRows.Err(); err != nil {
		return nil, err
	}

	if len(b.ByTargetKind) == 0 {
		return b, nil
	}

	// Find the snapshot to compare with, per (target, kind).
	comparedTargets := make([]string, 0, len(b.ByTargetKind))
	comparedKinds := make([]string, 0, len(b.ByTargetKind))
	comparedNums := make([]int, 0, len(b.ByTargetKind))
	for _, ld := range b.ByTargetKind {
		if len(ld.Snaps) == 0 {
			continue
		}
		ld.Chain = BuildSnapshotChain(ld.Snaps)
		ld.NewestNum = ld.Snaps[len(ld.Snaps)-1].Number
		if idx := ComparedSnapshotIndex(ld.Snaps, len(ld.Snaps)-1); idx >= 0 {
			ld.ComparedNum = ld.Snaps[idx].Number
		}
		comparedTargets = append(comparedTargets, ld.Snaps[0].ScopeTargetID)
		comparedKinds = append(comparedKinds, ld.Snaps[0].Kind)
		comparedNums = append(comparedNums, ld.ComparedNum)
	}

	// Query 2: aggregate item counts per (target, kind) in SQL, plus item-level metadata ONLY for
	// root_domains and web_servers (which drive nested target status in /progress & /children;
	// subdomains can have 50,000 rows so we NEVER load subdomain names during /progress!).
	observeProgressQuery("asset_history_counts")
	cRows, err := dbPool.Query(ctx, `
		WITH cmp AS (
			SELECT tid::uuid AS scope_target_id, kind, cmp_num
			  FROM unnest($1::text[], $2::text[], $3::int[]) AS u(tid, kind, cmp_num)
		),
		per_item AS (
			SELECT h.scope_target_id, h.kind, h.item, c.cmp_num,
			       BOOL_OR(h.to_number IS NULL) AS is_now,
			       MIN(h.from_number) AS min_from,
			       MAX(h.from_number) FILTER (WHERE h.to_number IS NULL) AS cur_from,
			       BOOL_OR(c.cmp_num > 0 AND h.from_number <= c.cmp_num AND (h.to_number IS NULL OR (h.to_number >= c.cmp_num AND h.removed_at IS NULL))) AS in_cmp,
			       BOOL_OR(h.to_number IS NOT NULL AND h.removed_at IS NULL) AS had_unremoved_closed,
			       BOOL_OR(h.to_number IS NOT NULL AND h.removed_at IS NOT NULL) AS had_removed_closed
			  FROM asset_history h
			  JOIN cmp c ON c.scope_target_id = h.scope_target_id AND c.kind = h.kind
			 GROUP BY h.scope_target_id, h.kind, h.item, c.cmp_num
		)
		SELECT scope_target_id::text, kind,
		       COUNT(*) FILTER (WHERE is_now AND cmp_num > 0 AND min_from > cmp_num)::int AS n_new,
		       COUNT(*) FILTER (WHERE is_now AND cmp_num > 0 AND min_from <= cmp_num AND (NOT in_cmp OR (cur_from > cmp_num AND had_removed_closed)))::int AS n_back,
		       COUNT(*) FILTER (WHERE NOT is_now AND had_unremoved_closed)::int AS n_gone
		  FROM per_item
		 GROUP BY scope_target_id, kind`,
		comparedTargets, comparedKinds, comparedNums)
	if err != nil {
		return nil, err
	}
	for cRows.Next() {
		var tid, kind string
		var nNew, nBack, nGone int
		if serr := cRows.Scan(&tid, &kind, &nNew, &nBack, &nGone); serr != nil {
			cRows.Close()
			return nil, serr
		}
		if ld := b.ByTargetKind[tid+"|"+kind]; ld != nil {
			ld.NewCount = nNew
			ld.BackCount = nBack
			ld.GoneCount = nGone
		}
	}
	cRows.Close()
	if err := cRows.Err(); err != nil {
		return nil, err
	}

	// Query 3: item-level states ONLY for nested-target lists (root_domains and web_servers),
	// never loading 50,000 subdomains into memory during /progress.
	observeProgressQuery("asset_history_nested_items")
	nRows, err := dbPool.Query(ctx, `
		SELECT scope_target_id::text, kind, item, label, from_number, to_number, found_by, removed_at
		  FROM asset_history
		 WHERE scope_target_id = ANY($1::uuid[])
		   AND kind IN ('root_domains', 'web_servers')
		 ORDER BY scope_target_id, kind, item, from_number ASC`, targetIDs)
	if err != nil {
		return nil, err
	}
	staysByKey := make(map[string][]AssetStay)
	for nRows.Next() {
		var st AssetStay
		if serr := nRows.Scan(&st.ScopeTargetID, &st.Kind, &st.Item, &st.Label, &st.FromNumber, &st.ToNumber, &st.FoundBy, &st.RemovedAt); serr != nil {
			nRows.Close()
			return nil, serr
		}
		mapKey := st.ScopeTargetID + "|" + st.Kind + "|" + st.Item
		staysByKey[mapKey] = append(staysByKey[mapKey], st)
	}
	nRows.Close()
	if err := nRows.Err(); err != nil {
		return nil, err
	}

	for _, stays := range staysByKey {
		if len(stays) == 0 {
			continue
		}
		tid := stays[0].ScopeTargetID
		kind := stays[0].Kind
		ld := b.ByTargetKind[tid+"|"+kind]
		if ld == nil {
			continue
		}
		sum := summarizeStays(stays, ld.Snaps, ld.SnapTimeByNo, ld.NewestNum, ld.ComparedNum)
		ld.Items[sum.Item] = sum
	}

	return b, nil
}

func summarizeStays(stays []AssetStay, snaps []AssetSnapshot, timeByNo map[int]time.Time, newestNum, comparedNum int) *assetItemHistSummary {
	first := stays[0]
	last := stays[len(stays)-1]
	sum := &assetItemHistSummary{
		Item:     first.Item,
		Label:    last.Label,
		EverSeen: true,
		FoundBy:  sortedUniqueStrings(last.FoundBy),
	}
	if t, ok := timeByNo[first.FromNumber]; ok {
		cp := t
		sum.FirstFound = &cp
	}

	isNow := last.ToNumber == nil
	if isNow {
		if t, ok := timeByNo[newestNum]; ok {
			cp := t
			sum.LastFound = &cp
		}
		if comparedNum > 0 {
			if first.FromNumber > comparedNum {
				sum.Tag = "new"
			} else {
				inCmp := false
				for _, st := range stays {
					if st.FromNumber <= comparedNum && (st.ToNumber == nil || (*st.ToNumber >= comparedNum && st.RemovedAt == nil)) {
						inCmp = true
						break
					}
				}
				returnedAfterTrim := len(stays) >= 2 && last.FromNumber > comparedNum && stays[len(stays)-2].RemovedAt != nil
				if !inCmp || returnedAfterTrim {
					sum.Tag = "back"
					// Check previous closed stay for removed_at or gone_since.
					if len(stays) >= 2 {
						prev := stays[len(stays)-2]
						if prev.RemovedAt != nil {
							cp := *prev.RemovedAt
							sum.RemovedAt = &cp
						} else if prev.ToNumber != nil {
							if gt := nextSnapshotTimeAfter(snaps, *prev.ToNumber); gt != nil {
								sum.GoneSince = gt
							} else if t, ok := timeByNo[*prev.ToNumber]; ok {
								cp := t
								sum.GoneSince = &cp
							}
						}
					}
				}
			}
		}
	} else {
		if last.ToNumber != nil {
			if t, ok := timeByNo[*last.ToNumber]; ok {
				cp := t
				sum.LastFound = &cp
			}
		}
		if last.RemovedAt != nil {
			cp := *last.RemovedAt
			sum.RemovedAt = &cp
			sum.Removed = true
		} else {
			sum.Gone = true
			sum.Tag = "gone"
			if comparedNum > 0 && last.ToNumber != nil && *last.ToNumber >= comparedNum {
				sum.GoneSinceLast = true
			}
			if last.ToNumber != nil {
				if gt := nextSnapshotTimeAfter(snaps, *last.ToNumber); gt != nil {
					sum.GoneSince = gt
				}
			}
		}
	}
	return sum
}

func nextSnapshotTimeAfter(snaps []AssetSnapshot, num int) *time.Time {
	for _, s := range snaps {
		if s.Number > num {
			cp := s.TakenAt
			return &cp
		}
	}
	return nil
}

// TargetChanges returns {New, Back} for a target according to BUILD.md section 4:
// Company: root_domains + web_servers; Wildcard: subdomains.
func (b *assetProgressBatch) TargetChanges(targetID, targetType string) *TargetAssetChanges {
	if b == nil {
		return nil
	}
	var nNew, nBack int
	switch strings.ToLower(strings.TrimSpace(targetType)) {
	case "company":
		if rd := b.ByTargetKind[targetID+"|"+AssetKindRootDomains]; rd != nil {
			nNew += rd.NewCount
			nBack += rd.BackCount
		}
		if ws := b.ByTargetKind[targetID+"|"+AssetKindWebServers]; ws != nil {
			nNew += ws.NewCount
			nBack += ws.BackCount
		}
	case "wildcard":
		if sd := b.ByTargetKind[targetID+"|"+AssetKindSubdomains]; sd != nil {
			nNew += sd.NewCount
			nBack += sd.BackCount
		}
	default:
		return nil
	}
	if nNew == 0 && nBack == 0 {
		return nil
	}
	return &TargetAssetChanges{New: nNew, Back: nBack}
}

// ItemSummary looks up the history summary for one item on a target.
func (b *assetProgressBatch) ItemSummary(targetID, kind, itemKey string) *assetItemHistSummary {
	if b == nil {
		return nil
	}
	ld := b.ByTargetKind[targetID+"|"+kind]
	if ld == nil {
		return nil
	}
	return ld.Items[itemKey]
}

// ---------------------------------------------------------------------------
// Existing install startup backfill (safe to run twice, one tx per target)
// ---------------------------------------------------------------------------

// BackfillAssetHistory populates initial asset_snapshots and asset_history rows for existing
// targets that have no snapshots yet. Designed to run once in a background goroutine on startup.
func BackfillAssetHistory(ctx context.Context) {
	if err := BackfillAssetHistorySync(ctx); err != nil {
		log.Printf("[ASSET-HISTORY] Startup backfill warning: %v", err)
	}
}

// BackfillAssetHistorySync runs the idempotent asset history backfill synchronously (used by tests
// and called by BackfillAssetHistory).
func BackfillAssetHistorySync(ctx context.Context) error {
	if dbPool == nil {
		return nil
	}
	rows, err := dbPool.Query(ctx, `
		SELECT st.id::text, st.type
		  FROM scope_targets st
		 WHERE st.type IN ('Company', 'Wildcard')
		   AND NOT EXISTS (
				SELECT 1 FROM asset_snapshots s WHERE s.scope_target_id = st.id
		   )
		 ORDER BY st.created_at ASC`)
	if err != nil {
		return err
	}
	type targetPair struct {
		id, typ string
	}
	var targets []targetPair
	for rows.Next() {
		var tp targetPair
		if serr := rows.Scan(&tp.id, &tp.typ); serr == nil {
			targets = append(targets, tp)
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}

	filled := 0
	for _, tp := range targets {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err := backfillAssetHistoryForTarget(ctx, tp.id, tp.typ); err != nil {
			log.Printf("[ASSET-HISTORY] Backfill failed for target %s (%s): %v", tp.id, tp.typ, err)
			continue
		}
		filled++
	}
	if filled > 0 {
		log.Printf("[ASSET-HISTORY] Backfilled initial history for %d target(s)", filled)
	}
	return nil
}

func backfillAssetHistoryForTarget(ctx context.Context, targetID, targetType string) error {
	tx, err := dbPool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)

	// Guard inside the transaction so running backfill twice concurrently or sequentially is a no-op.
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext('asset_backfill:' || $1))`, targetID); err != nil {
		return err
	}
	var existing int
	if err := tx.QueryRow(ctx, `SELECT COUNT(*)::int FROM asset_snapshots WHERE scope_target_id = $1::uuid`, targetID).Scan(&existing); err != nil {
		return err
	}
	if existing > 0 {
		return nil
	}

	switch targetType {
	case "Company":
		if err := backfillCompanyRangesTx(ctx, tx, targetID); err != nil {
			return err
		}
		if err := backfillCompanyRootDomainsTx(ctx, tx, targetID); err != nil {
			return err
		}
		if err := backfillCompanyWebServersTx(ctx, tx, targetID); err != nil {
			return err
		}
	case "Wildcard":
		if err := backfillWildcardSubdomainsTx(ctx, tx, targetID); err != nil {
			return err
		}
		if err := backfillWildcardWebServersTx(ctx, tx, targetID); err != nil {
			return err
		}
	}

	return tx.Commit(ctx)
}

func backfillCompanyRangesTx(ctx context.Context, tx pgx.Tx, targetID string) error {
	var maxAt *time.Time
	rows, err := tx.Query(ctx, `
		SELECT cidr_block, COALESCE(source, ''), created_at AT TIME ZONE 'UTC'
		  FROM consolidated_network_ranges
		 WHERE scope_target_id = $1::uuid`, targetID)
	if err != nil {
		return err
	}
	byKey := map[string][]string{}
	for rows.Next() {
		var cidr, src string
		var ts time.Time
		if rows.Scan(&cidr, &src, &ts) == nil {
			k := CanonicalAssetKey(AssetKindNetworkRanges, cidr)
			if k == "" {
				continue
			}
			for _, part := range strings.Split(src, ",") {
				if p := strings.TrimSpace(part); p != "" {
					byKey[k] = append(byKey[k], p)
				}
			}
			if maxAt == nil || ts.After(*maxAt) {
				cp := ts
				maxAt = &cp
			}
		}
	}
	rows.Close()
	if len(byKey) == 0 {
		return nil
	}
	// Enrich found_by from stored scans where they still have the range.
	if _, srcByCIDR, _, _, serr := CollectNetworkRangesWithSources(ctx, tx, targetID); serr == nil {
		for k, srcs := range srcByCIDR {
			if _, ok := byKey[k]; ok && len(srcs) > 0 {
				byKey[k] = srcs
			}
		}
	}
	entries := make([]AssetSnapshotEntry, 0, len(byKey))
	for k, srcs := range byKey {
		entries = append(entries, AssetSnapshotEntry{Item: k, Label: k, FoundBy: sortedUniqueStrings(srcs)})
	}
	takenAt := time.Now().UTC()
	if maxAt != nil {
		takenAt = maxAt.UTC()
	}
	_, _, err = RecordAssetSnapshotTx(ctx, tx, targetID, AssetKindNetworkRanges, entries, takenAt, takenAt)
	return err
}

func backfillCompanyRootDomainsTx(ctx context.Context, tx pgx.Tx, targetID string) error {
	var maxAt *time.Time
	rows, err := tx.Query(ctx, `
		SELECT domain, COALESCE(source, ''), created_at AT TIME ZONE 'UTC'
		  FROM consolidated_company_domains
		 WHERE scope_target_id = $1::uuid`, targetID)
	if err != nil {
		return err
	}
	byKey := map[string][]string{}
	for rows.Next() {
		var dom, src string
		var ts time.Time
		if rows.Scan(&dom, &src, &ts) == nil {
			k := CanonicalAssetKey(AssetKindRootDomains, dom)
			if k == "" {
				continue
			}
			if src != "" {
				byKey[k] = append(byKey[k], src)
			}
			if maxAt == nil || ts.After(*maxAt) {
				cp := ts
				maxAt = &cp
			}
		}
	}
	rows.Close()
	if len(byKey) == 0 {
		return nil
	}
	if srcMap, _, _, serr := CollectCompanyRootDomainsWithSources(ctx, tx, targetID); serr == nil {
		for k, srcs := range srcMap {
			if _, ok := byKey[k]; ok && len(srcs) > 0 {
				byKey[k] = srcs
			}
		}
	}
	entries := make([]AssetSnapshotEntry, 0, len(byKey))
	for k, srcs := range byKey {
		entries = append(entries, AssetSnapshotEntry{Item: k, Label: k, FoundBy: sortedUniqueStrings(srcs)})
	}
	takenAt := time.Now().UTC()
	if maxAt != nil {
		takenAt = maxAt.UTC()
	}
	_, _, err = RecordAssetSnapshotTx(ctx, tx, targetID, AssetKindRootDomains, entries, takenAt, takenAt)
	return err
}

func backfillWildcardSubdomainsTx(ctx context.Context, tx pgx.Tx, targetID string) error {
	var maxAt *time.Time
	rows, err := tx.Query(ctx, `
		SELECT subdomain, created_at AT TIME ZONE 'UTC'
		  FROM consolidated_subdomains
		 WHERE scope_target_id = $1::uuid`, targetID)
	if err != nil {
		return err
	}
	byKey := map[string][]string{}
	for rows.Next() {
		var sub string
		var ts time.Time
		if rows.Scan(&sub, &ts) == nil {
			k := CanonicalAssetKey(AssetKindSubdomains, sub)
			if k == "" {
				continue
			}
			byKey[k] = nil
			if maxAt == nil || ts.After(*maxAt) {
				cp := ts
				maxAt = &cp
			}
		}
	}
	rows.Close()
	if len(byKey) == 0 {
		return nil
	}
	if srcMap, _, _, _, serr := CollectSubdomainsWithSources(ctx, tx, targetID); serr == nil {
		for k, srcs := range srcMap {
			if _, ok := byKey[k]; ok && len(srcs) > 0 {
				byKey[k] = srcs
			}
		}
	}
	entries := make([]AssetSnapshotEntry, 0, len(byKey))
	for k, srcs := range byKey {
		entries = append(entries, AssetSnapshotEntry{Item: k, Label: k, FoundBy: sortedUniqueStrings(srcs)})
	}
	takenAt := time.Now().UTC()
	if maxAt != nil {
		takenAt = maxAt.UTC()
	}
	_, _, err = RecordAssetSnapshotTx(ctx, tx, targetID, AssetKindSubdomains, entries, takenAt, takenAt)
	return err
}

func backfillCompanyWebServersTx(ctx context.Context, tx pgx.Tx, targetID string) error {
	type scanRow struct {
		scanID  string
		takenAt time.Time
	}
	sRows, err := tx.Query(ctx, `
		SELECT scan_id::text, COALESCE(finished_at, created_at AT TIME ZONE 'UTC')
		  FROM ip_port_scans
		 WHERE scope_target_id = $1::uuid AND status IN ('success', 'completed')
		 ORDER BY created_at ASC, scan_id ASC`, targetID)
	if err != nil {
		return err
	}
	var scans []scanRow
	for sRows.Next() {
		var sr scanRow
		if sRows.Scan(&sr.scanID, &sr.takenAt) == nil {
			scans = append(scans, sr)
		}
	}
	sRows.Close()

	idMap, _ := loadServerIdentities(ctx, []string{targetID}, true)
	foundAt := keysByName(idMap[targetID])

	var lastEntries []AssetSnapshotEntry
	var lastTakenAt time.Time
	for _, sr := range scans {
		uRows, uerr := tx.Query(ctx, `
			SELECT DISTINCT url
			  FROM live_web_servers
			 WHERE scan_id = $1::uuid AND url IS NOT NULL AND url <> ''
			 ORDER BY url ASC`, sr.scanID)
		if uerr != nil {
			return uerr
		}
		var entries []AssetSnapshotEntry
		for uRows.Next() {
			var u string
			if uRows.Scan(&u) == nil {
				k := CanonicalAssetKey(AssetKindWebServers, u)
				if k == "" {
					continue
				}
				if fk, ok := foundAt[k]; ok {
					k = fk
				}
				entries = append(entries, AssetSnapshotEntry{
					Item:    k,
					Label:   u,
					FoundBy: []string{"ip_port_scan"},
				})
			}
		}
		uRows.Close()
		if _, _, err := RecordAssetSnapshotTx(ctx, tx, targetID, AssetKindWebServers, entries, sr.takenAt.UTC(), sr.takenAt.UTC()); err != nil {
			return err
		}
		lastEntries = entries
		lastTakenAt = sr.takenAt.UTC()
	}

	// Ensure final snapshot matches what is currently live (e.g. if a later stopped scan added servers).
	curEntries, latestToolAt, err := collectWebServerSnapshotEntries(ctx, targetID, "Company")
	if err != nil {
		return err
	}
	if len(curEntries) > 0 || len(scans) > 0 {
		if !sameSnapshotEntryKeys(lastEntries, curEntries) {
			at := latestToolAt
			if at.IsZero() {
				at = time.Now().UTC()
			}
			if at.Before(lastTakenAt) {
				at = lastTakenAt
			}
			if _, _, err := RecordAssetSnapshotTx(ctx, tx, targetID, AssetKindWebServers, curEntries, at, at); err != nil {
				return err
			}
		}
	}
	return nil
}

func backfillWildcardWebServersTx(ctx context.Context, tx pgx.Tx, targetID string) error {
	type scanRow struct {
		result  string
		takenAt time.Time
	}
	sRows, err := tx.Query(ctx, `
		SELECT COALESCE(result, ''), COALESCE(finished_at, created_at AT TIME ZONE 'UTC')
		  FROM httpx_scans
		 WHERE scope_target_id = $1::uuid AND status IN ('success', 'completed')
		 ORDER BY created_at ASC, scan_id ASC`, targetID)
	if err != nil {
		return err
	}
	var scans []scanRow
	for sRows.Next() {
		var sr scanRow
		if sRows.Scan(&sr.result, &sr.takenAt) == nil {
			scans = append(scans, sr)
		}
	}
	sRows.Close()

	var lastEntries []AssetSnapshotEntry
	var lastTakenAt time.Time
	for _, sr := range scans {
		urls := parseHttpxURLsFromResult(sr.result)
		entries := make([]AssetSnapshotEntry, 0, len(urls))
		for _, u := range urls {
			k := CanonicalAssetKey(AssetKindWebServers, u)
			if k == "" {
				continue
			}
			entries = append(entries, AssetSnapshotEntry{
				Item:    k,
				Label:   u,
				FoundBy: []string{"httpx"},
			})
		}
		if _, _, err := RecordAssetSnapshotTx(ctx, tx, targetID, AssetKindWebServers, entries, sr.takenAt.UTC(), sr.takenAt.UTC()); err != nil {
			return err
		}
		lastEntries = entries
		lastTakenAt = sr.takenAt.UTC()
	}

	curEntries, latestToolAt, err := collectWebServerSnapshotEntries(ctx, targetID, "Wildcard")
	if err != nil {
		return err
	}
	if len(curEntries) > 0 || len(scans) > 0 {
		if !sameSnapshotEntryKeys(lastEntries, curEntries) {
			at := latestToolAt
			if at.IsZero() {
				at = time.Now().UTC()
			}
			if at.Before(lastTakenAt) {
				at = lastTakenAt
			}
			if _, _, err := RecordAssetSnapshotTx(ctx, tx, targetID, AssetKindWebServers, curEntries, at, at); err != nil {
				return err
			}
		}
	}
	return nil
}

func parseHttpxURLsFromResult(result string) []string {
	var out []string
	seen := map[string]bool{}
	for _, line := range strings.Split(result, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var u string
		if strings.HasPrefix(line, "{") {
			var obj map[string]interface{}
			if json.Unmarshal([]byte(line), &obj) == nil {
				u, _ = obj["url"].(string)
			}
		} else if strings.HasPrefix(line, "http://") || strings.HasPrefix(line, "https://") {
			u = strings.Fields(line)[0]
		}
		u = strings.TrimSpace(u)
		if u == "" {
			continue
		}
		k := CanonicalAssetKey(AssetKindWebServers, u)
		if k != "" && !seen[k] {
			seen[k] = true
			out = append(out, u)
		}
	}
	return out
}

func sameSnapshotEntryKeys(a, b []AssetSnapshotEntry) bool {
	if len(a) != len(b) {
		return false
	}
	setA := make(map[string]bool, len(a))
	for _, e := range a {
		setA[e.Item] = true
	}
	for _, e := range b {
		if !setA[e.Item] {
			return false
		}
	}
	return true
}
