package utils

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"sort"
	"time"

	"github.com/gorilla/mux"
	"github.com/jackc/pgx/v5"
)

type ConsolidatedNetworkRange struct {
	ID           string `json:"id"`
	CIDRBlock    string `json:"cidr_block"`
	ASN          string `json:"asn"`
	Organization string `json:"organization"`
	Description  string `json:"description"`
	Country      string `json:"country"`
	Source       string `json:"source"`
	ScanType     string `json:"scan_type,omitempty"`
}

// CollectNetworkRangesWithSources collects network ranges from the newest finished run of each
// tool (Amass Intel, Metabigor, and custom tools with gives = 'network_ranges') without writing
// anything. Returns sorted ConsolidatedNetworkRange rows, canonical CIDR -> sorted unique sources,
// latest finished tool timestamp, and per-tool finished timestamps.
func CollectNetworkRangesWithSources(
	ctx context.Context,
	q domainSourceQuerier,
	scopeTargetID string,
) ([]ConsolidatedNetworkRange, map[string][]string, time.Time, map[string]time.Time, error) {
	rangeMap := make(map[string]ConsolidatedNetworkRange)
	sourcesByCIDR := make(map[string]map[string]bool)
	toolRunAt := make(map[string]time.Time)
	var latestToolAt time.Time

	recordRunAt := func(tool string, at time.Time) {
		if at.IsZero() {
			return
		}
		at = at.UTC()
		if prev, ok := toolRunAt[tool]; !ok || at.After(prev) {
			toolRunAt[tool] = at
		}
		if at.After(latestToolAt) {
			latestToolAt = at
		}
	}
	add := func(found ConsolidatedNetworkRange) {
		srcTag := found.Source
		if found.ScanType == announcedRangesSource {
			found.Source = announcedRangesSource
			srcTag = announcedRangesSource
		}
		canon := CanonicalAssetKey(AssetKindNetworkRanges, found.CIDRBlock)
		if canon != "" {
			if sourcesByCIDR[canon] == nil {
				sourcesByCIDR[canon] = make(map[string]bool)
			}
			if srcTag != "" {
				sourcesByCIDR[canon][srcTag] = true
			}
		}
		key := found.CIDRBlock + "|" + found.ASN
		if earlier, seen := rangeMap[key]; seen {
			rangeMap[key] = mergeFoundRange(earlier, found)
		} else {
			rangeMap[key] = found
		}
	}

	// 1. Newest finished Amass Intel scan ('success' or 'completed').
	var amassScanID string
	var amassAt *time.Time
	aMeta, aErr := q.Query(ctx, `
		SELECT scan_id::text, COALESCE(finished_at, created_at AT TIME ZONE 'UTC')
		FROM amass_intel_scans
		WHERE scope_target_id = $1 AND status IN ('success', 'completed')
		ORDER BY created_at DESC, scan_id DESC
		LIMIT 1`, scopeTargetID)
	if aErr == nil {
		if aMeta.Next() {
			_ = aMeta.Scan(&amassScanID, &amassAt)
		}
		aMeta.Close()
	}
	if amassScanID != "" {
		if amassAt != nil {
			recordRunAt("amass_intel", *amassAt)
		}
		amassRows, err := q.Query(ctx, `
			SELECT id, cidr_block, COALESCE(asn, ''), COALESCE(organization, ''),
				COALESCE(description, ''), COALESCE(country, ''), COALESCE(scan_type, '')
			FROM intel_network_ranges
			WHERE scan_id = $1::uuid`, amassScanID)
		if err != nil {
			log.Printf("[NETWORK-CONSOLIDATION] [ERROR] Failed to get Amass Intel network ranges: %v", err)
		} else {
			for amassRows.Next() {
				found := ConsolidatedNetworkRange{Source: "amass_intel"}
				if err := amassRows.Scan(&found.ID, &found.CIDRBlock, &found.ASN, &found.Organization,
					&found.Description, &found.Country, &found.ScanType); err == nil {
					add(found)
				}
			}
			amassRows.Close()
		}
	}

	// 2. Newest finished Metabigor scan ('success' or 'completed').
	var metaScanID string
	var metaAt *time.Time
	mMeta, mErr := q.Query(ctx, `
		SELECT scan_id::text, COALESCE(finished_at, created_at AT TIME ZONE 'UTC')
		FROM metabigor_company_scans
		WHERE scope_target_id = $1 AND status IN ('success', 'completed')
		ORDER BY created_at DESC, scan_id DESC
		LIMIT 1`, scopeTargetID)
	if mErr == nil {
		if mMeta.Next() {
			_ = mMeta.Scan(&metaScanID, &metaAt)
		}
		mMeta.Close()
	}
	if metaScanID != "" {
		if metaAt != nil {
			recordRunAt("metabigor", *metaAt)
		}
		metabigorRows, err := q.Query(ctx, `
			SELECT id, cidr_block, COALESCE(asn, ''), COALESCE(organization, ''),
				COALESCE(country, ''), COALESCE(scan_type, '')
			FROM metabigor_network_ranges
			WHERE scan_id = $1::uuid`, metaScanID)
		if err != nil {
			log.Printf("[NETWORK-CONSOLIDATION] [ERROR] Failed to get Metabigor network ranges: %v", err)
		} else {
			for metabigorRows.Next() {
				found := ConsolidatedNetworkRange{Source: "metabigor"}
				if err := metabigorRows.Scan(&found.ID, &found.CIDRBlock, &found.ASN, &found.Organization,
					&found.Country, &found.ScanType); err == nil {
					add(found)
				}
			}
			metabigorRows.Close()
		}
	}

	// 3. Newest finished custom tool run per tool_slug with gives = 'network_ranges'.
	customRunRows, crErr := q.Query(ctx, `
		SELECT DISTINCT ON (tool_slug) scan_id::text, tool_slug, COALESCE(finished_at, created_at)
		FROM custom_tool_runs
		WHERE scope_target_id = $1::uuid
		  AND gives = 'network_ranges'
		  AND status IN ('success', 'partial')
		ORDER BY tool_slug, created_at DESC, scan_id DESC`, scopeTargetID)
	if crErr == nil {
		type crInfo struct {
			scanID string
			slug   string
		}
		var runs []crInfo
		for customRunRows.Next() {
			var sid, slug string
			var createdAt time.Time
			if customRunRows.Scan(&sid, &slug, &createdAt) == nil {
				recordRunAt("own:"+slug, createdAt)
				runs = append(runs, crInfo{scanID: sid, slug: slug})
			}
		}
		customRunRows.Close()
		if len(runs) > 0 {
			scanIDs := make([]string, len(runs))
			slugByScan := make(map[string]string, len(runs))
			for i, r := range runs {
				scanIDs[i] = r.scanID
				slugByScan[r.scanID] = "own:" + r.slug
			}
			itemRows, iErr := q.Query(ctx, `
				SELECT scan_id::text, value
				FROM custom_tool_items
				WHERE scan_id = ANY($1::uuid[])`, scanIDs)
			if iErr == nil {
				for itemRows.Next() {
					var sid, rawVal string
					if itemRows.Scan(&sid, &rawVal) == nil {
						_, ipNet, perr := net.ParseCIDR(rawVal)
						if perr != nil || ipNet == nil {
							continue
						}
						add(ConsolidatedNetworkRange{
							CIDRBlock: ipNet.String(),
							Source:    slugByScan[sid],
						})
					}
				}
				itemRows.Close()
			}
		}
	}

	consolidatedRanges := make([]ConsolidatedNetworkRange, 0, len(rangeMap))
	for _, networkRange := range rangeMap {
		consolidatedRanges = append(consolidatedRanges, networkRange)
	}
	sort.Slice(consolidatedRanges, func(i, j int) bool {
		_, netA, errA := net.ParseCIDR(consolidatedRanges[i].CIDRBlock)
		_, netB, errB := net.ParseCIDR(consolidatedRanges[j].CIDRBlock)
		if errA != nil || errB != nil {
			return consolidatedRanges[i].CIDRBlock < consolidatedRanges[j].CIDRBlock
		}
		return netA.String() < netB.String()
	})

	srcOut := make(map[string][]string, len(sourcesByCIDR))
	for cidr, set := range sourcesByCIDR {
		srcs := make([]string, 0, len(set))
		for s := range set {
			srcs = append(srcs, s)
		}
		sort.Strings(srcs)
		srcOut[cidr] = srcs
	}
	return consolidatedRanges, srcOut, latestToolAt, toolRunAt, nil
}

// ConsolidateNetworkRanges consolidates network ranges from the newest finished run of each
// source and records an asset snapshot in the same transaction.
func ConsolidateNetworkRanges(scopeTargetID string) ([]ConsolidatedNetworkRange, error) {
	log.Printf("[NETWORK-CONSOLIDATION] [INFO] Starting network range consolidation for scope target: %s", scopeTargetID)
	ctx := context.Background()

	tx, err := dbPool.Begin(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to start transaction: %v", err)
	}
	defer tx.Rollback(ctx)

	consolidatedRanges, sourcesByCIDR, latestToolAt, _, err := CollectNetworkRangesWithSources(ctx, tx, scopeTargetID)
	if err != nil {
		return nil, err
	}

	log.Printf("[NETWORK-CONSOLIDATION] [INFO] Total unique network ranges found: %d", len(consolidatedRanges))

	_, err = tx.Exec(ctx, `DELETE FROM consolidated_network_ranges WHERE scope_target_id = $1`, scopeTargetID)
	if err != nil {
		return nil, fmt.Errorf("failed to delete old consolidated network ranges: %v", err)
	}

	for _, networkRange := range consolidatedRanges {
		_, err = tx.Exec(ctx, `
			INSERT INTO consolidated_network_ranges (scope_target_id, cidr_block, asn, organization, description, country, source, scan_type)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
			ON CONFLICT (scope_target_id, cidr_block, source) DO UPDATE SET
				asn = EXCLUDED.asn,
				organization = EXCLUDED.organization,
				description = EXCLUDED.description,
				country = EXCLUDED.country,
				scan_type = EXCLUDED.scan_type`,
			scopeTargetID, networkRange.CIDRBlock, networkRange.ASN, networkRange.Organization,
			networkRange.Description, networkRange.Country, networkRange.Source, networkRange.ScanType)
		if err != nil {
			return nil, fmt.Errorf("failed to insert consolidated network range: %v", err)
		}
	}

	snapEntries := make([]AssetSnapshotEntry, 0, len(sourcesByCIDR))
	for cidr, srcs := range sourcesByCIDR {
		snapEntries = append(snapEntries, AssetSnapshotEntry{
			Item:    cidr,
			Label:   cidr,
			FoundBy: srcs,
		})
	}
	if _, _, err := RecordAssetSnapshotTx(ctx, tx, scopeTargetID, AssetKindNetworkRanges, snapEntries, time.Now().UTC(), latestToolAt); err != nil {
		return nil, fmt.Errorf("failed to record network ranges snapshot: %v", err)
	}

	if err = tx.Commit(ctx); err != nil {
		return nil, fmt.Errorf("failed to commit transaction: %v", err)
	}
	RecordServerStepDone(ctx, scopeTargetID, "company/network-ranges/consolidate")

	return consolidatedRanges, nil
}

// mergeFoundRange joins two finds of the same range. What a tool says goes before what RIPEstat says,
// and RIPEstat is only named as the source of a range that no tool found.
func mergeFoundRange(earlier, found ConsolidatedNetworkRange) ConsolidatedNetworkRange {
	if found.Source == announcedRangesSource {
		return earlier
	}
	if earlier.Source == announcedRangesSource {
		return found
	}
	if found.Source == "metabigor" {
		earlier.ScanType = found.ScanType
		if earlier.Source == "amass_intel" {
			earlier.Source = "amass_intel, metabigor"
		}
	}
	return earlier
}

// networkRangeSource names the tables one range discovery tool writes to, and the columns that say who
// owns a network.
type networkRangeSource struct {
	ranges string
	scans  string
	asns   string
	owner  string
}

var (
	amassIntelRangeSource = networkRangeSource{ranges: "intel_network_ranges", scans: "amass_intel_scans",
		asns: "intel_asn_data", owner: "organization, description, country"}
	metabigorRangeSource = networkRangeSource{ranges: "metabigor_network_ranges", scans: "metabigor_company_scans",
		asns: "metabigor_asn_data", owner: "organization, country"}
)

// trimNetworkRange deletes one range, with the copies that the tool's other scans of the same
// target hold, because the consolidation reads all of them. It returns 0 when the range is unknown.
func trimNetworkRange(ctx context.Context, src networkRangeSource, rangeID string) (int64, error) {
	tx, err := dbPool.Begin(ctx)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback(ctx)

	var scopeTargetID, cidr, asn string
	err = tx.QueryRow(ctx, `
		SELECT s.scope_target_id::text, r.cidr_block, COALESCE(r.asn, '')
		FROM `+src.ranges+` r JOIN `+src.scans+` s ON r.scan_id = s.scan_id
		WHERE r.id = $1`, rangeID).Scan(&scopeTargetID, &cidr, &asn)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	deleted, err := tx.Exec(ctx, `
		DELETE FROM `+src.ranges+` r USING `+src.scans+` s
		WHERE r.scan_id = s.scan_id AND s.scope_target_id = $1
		AND r.cidr_block = $2 AND COALESCE(r.asn, '') = $3`, scopeTargetID, cidr, asn)
	if err != nil {
		return 0, err
	}
	if err := dropTrimmedConsolidatedRanges(ctx, tx, scopeTargetID, []string{cidr}); err != nil {
		return 0, err
	}
	return deleted.RowsAffected(), tx.Commit(ctx)
}

// trimNetworkRangesOfScan deletes every range that one scan found.
func trimNetworkRangesOfScan(ctx context.Context, src networkRangeSource, scanID string) (int64, error) {
	tx, err := dbPool.Begin(ctx)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback(ctx)

	var scopeTargetID string
	err = tx.QueryRow(ctx, `SELECT scope_target_id::text FROM `+src.scans+` WHERE scan_id = $1`, scanID).Scan(&scopeTargetID)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	rows, err := tx.Query(ctx, `DELETE FROM `+src.ranges+` WHERE scan_id = $1 RETURNING cidr_block`, scanID)
	if err != nil {
		return 0, err
	}
	cidrs, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return 0, err
	}
	if err := dropTrimmedConsolidatedRanges(ctx, tx, scopeTargetID, cidrs); err != nil {
		return 0, err
	}
	return int64(len(cidrs)), tx.Commit(ctx)
}

// dropTrimmedConsolidatedRanges takes the given ranges out of the consolidated list, which is what
// the port scan reads, unless the newest finished scan of another tool still holds them.
// Any range that leaves the consolidated list is also closed with removed_at in asset_history.
func dropTrimmedConsolidatedRanges(ctx context.Context, tx pgx.Tx, scopeTargetID string, cidrs []string) error {
	rows, err := tx.Query(ctx, `
		DELETE FROM consolidated_network_ranges c
		WHERE c.scope_target_id = $1 AND c.cidr_block = ANY($2)
		AND NOT EXISTS (
			SELECT 1 FROM intel_network_ranges r JOIN amass_intel_scans s ON r.scan_id = s.scan_id
			WHERE s.scope_target_id = $1 AND `+LatestFinishedScanFilter("amass_intel_scans", "s")+` AND r.cidr_block = c.cidr_block)
		AND NOT EXISTS (
			SELECT 1 FROM metabigor_network_ranges r JOIN metabigor_company_scans s ON r.scan_id = s.scan_id
			WHERE s.scope_target_id = $1 AND `+LatestFinishedScanFilter("metabigor_company_scans", "s")+` AND r.cidr_block = c.cidr_block)
		RETURNING c.cidr_block`,
		scopeTargetID, cidrs)
	if err != nil {
		return fmt.Errorf("remove the trimmed ranges from the consolidated list: %w", err)
	}
	removed, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return fmt.Errorf("collect removed ranges: %w", err)
	}
	if len(removed) > 0 {
		if merr := MarkAssetHistoryRemovedTx(ctx, tx, scopeTargetID, AssetKindNetworkRanges, removed); merr != nil {
			return fmt.Errorf("mark trimmed ranges removed in history: %w", merr)
		}
	}
	return nil
}

// HandleConsolidateNetworkRanges handles the HTTP request to consolidate network ranges
func HandleConsolidateNetworkRanges(w http.ResponseWriter, r *http.Request) {
	vars := mux.Vars(r)
	scopeTargetID := vars["id"]
	if scopeTargetID == "" {
		http.Error(w, "Scope target ID is required", http.StatusBadRequest)
		return
	}

	consolidatedRanges, err := ConsolidateNetworkRanges(scopeTargetID)
	if err != nil {
		log.Printf("[NETWORK-CONSOLIDATION] [ERROR] Failed to consolidate network ranges: %v", err)
		http.Error(w, "Failed to consolidate network ranges", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"count":          len(consolidatedRanges),
		"network_ranges": consolidatedRanges,
	})
}

// GetConsolidatedNetworkRanges retrieves consolidated network ranges for a scope target
func GetConsolidatedNetworkRanges(w http.ResponseWriter, r *http.Request) {
	vars := mux.Vars(r)
	scopeTargetID := vars["id"]
	if scopeTargetID == "" {
		http.Error(w, "Scope target ID is required", http.StatusBadRequest)
		return
	}

	query := `SELECT cidr_block, COALESCE(asn, ''), COALESCE(organization, ''), COALESCE(description, ''),
				COALESCE(country, ''), source, scan_type
			  FROM consolidated_network_ranges 
			  WHERE scope_target_id = $1 
			  ORDER BY cidr_block ASC`
	rows, err := dbPool.Query(context.Background(), query, scopeTargetID)
	if err != nil {
		http.Error(w, "Failed to get consolidated network ranges", http.StatusInternalServerError)
		return
	}
	defer rows.Close()

	var networkRanges []ConsolidatedNetworkRange
	for rows.Next() {
		var networkRange ConsolidatedNetworkRange
		var scanType *string
		if err := rows.Scan(&networkRange.CIDRBlock, &networkRange.ASN, &networkRange.Organization,
			&networkRange.Description, &networkRange.Country, &networkRange.Source, &scanType); err != nil {
			continue
		}
		if scanType != nil {
			networkRange.ScanType = *scanType
		}
		networkRanges = append(networkRanges, networkRange)
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"count":          len(networkRanges),
		"network_ranges": networkRanges,
	})
}
