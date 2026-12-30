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

// ConsolidateNetworkRanges consolidates network ranges from Amass Intel and Metabigor sources
func ConsolidateNetworkRanges(scopeTargetID string) ([]ConsolidatedNetworkRange, error) {
	log.Printf("[NETWORK-CONSOLIDATION] [INFO] Starting network range consolidation for scope target: %s", scopeTargetID)

	// Start a transaction
	tx, err := dbPool.Begin(context.Background())
	if err != nil {
		return nil, fmt.Errorf("failed to start transaction: %v", err)
	}
	defer tx.Rollback(context.Background())

	// Unique network ranges by CIDR and ASN
	rangeMap := make(map[string]ConsolidatedNetworkRange)
	add := func(found ConsolidatedNetworkRange) {
		if found.ScanType == announcedRangesSource {
			found.Source = announcedRangesSource
		}
		key := found.CIDRBlock + "|" + found.ASN
		if earlier, seen := rangeMap[key]; seen {
			rangeMap[key] = mergeFoundRange(earlier, found)
		} else {
			rangeMap[key] = found
		}
	}

	// 1. Get network ranges from every successful Amass Intel scan. The Trim window lists the same
	// scans, so a range that is scanned can always be seen and removed there.
	log.Printf("[NETWORK-CONSOLIDATION] [INFO] Fetching Amass Intel network ranges...")
	amassRows, err := tx.Query(context.Background(), `
		SELECT inr.id, inr.cidr_block, COALESCE(inr.asn, ''), COALESCE(inr.organization, ''),
			COALESCE(inr.description, ''), COALESCE(inr.country, ''), inr.scan_type
		FROM intel_network_ranges inr
		JOIN amass_intel_scans ais ON inr.scan_id = ais.scan_id
		WHERE ais.scope_target_id = $1 AND ais.status = 'success'
		ORDER BY ais.created_at DESC`, scopeTargetID)

	if err != nil {
		log.Printf("[NETWORK-CONSOLIDATION] [ERROR] Failed to get Amass Intel network ranges: %v", err)
	} else {
		defer amassRows.Close()
		for amassRows.Next() {
			found := ConsolidatedNetworkRange{Source: "amass_intel"}
			if err := amassRows.Scan(&found.ID, &found.CIDRBlock, &found.ASN, &found.Organization,
				&found.Description, &found.Country, &found.ScanType); err == nil {
				add(found)
			}
		}
	}

	// 2. Get network ranges from every successful Metabigor scan
	log.Printf("[NETWORK-CONSOLIDATION] [INFO] Fetching Metabigor network ranges...")
	metabigorRows, err := tx.Query(context.Background(), `
		SELECT mnr.id, mnr.cidr_block, COALESCE(mnr.asn, ''), COALESCE(mnr.organization, ''),
			COALESCE(mnr.country, ''), mnr.scan_type
		FROM metabigor_network_ranges mnr
		JOIN metabigor_company_scans mcs ON mnr.scan_id = mcs.scan_id
		WHERE mcs.scope_target_id = $1 AND mcs.status = 'success'
		ORDER BY mcs.created_at DESC`, scopeTargetID)

	if err != nil {
		log.Printf("[NETWORK-CONSOLIDATION] [ERROR] Failed to get Metabigor network ranges: %v", err)
	} else {
		defer metabigorRows.Close()
		for metabigorRows.Next() {
			found := ConsolidatedNetworkRange{Source: "metabigor"}
			if err := metabigorRows.Scan(&found.ID, &found.CIDRBlock, &found.ASN, &found.Organization,
				&found.Country, &found.ScanType); err == nil {
				add(found)
			}
		}
	}

	// 3. Get network ranges from the newest finished custom tool run per tool_slug with gives = 'network_ranges'
	customRangeRows, cerr := tx.Query(context.Background(), `
		SELECT r.tool_slug, i.value
		FROM custom_tool_items i
		JOIN (
			SELECT DISTINCT ON (tool_slug) scan_id, tool_slug
			FROM custom_tool_runs
			WHERE scope_target_id = $1::uuid
			  AND gives = 'network_ranges'
			  AND status IN ('success', 'partial')
			ORDER BY tool_slug, created_at DESC
		) r ON i.scan_id = r.scan_id`, scopeTargetID)
	if cerr != nil {
		log.Printf("[NETWORK-CONSOLIDATION] [ERROR] Failed to get custom tool network ranges: %v", cerr)
	} else {
		defer customRangeRows.Close()
		for customRangeRows.Next() {
			var slug, rawVal string
			if customRangeRows.Scan(&slug, &rawVal) == nil {
				_, ipNet, perr := net.ParseCIDR(rawVal)
				if perr != nil || ipNet == nil {
					continue
				}
				add(ConsolidatedNetworkRange{
					CIDRBlock: ipNet.String(),
					Source:    "own:" + slug,
				})
			}
		}
	}

	// Convert to sorted slice
	var consolidatedRanges []ConsolidatedNetworkRange
	for _, networkRange := range rangeMap {
		consolidatedRanges = append(consolidatedRanges, networkRange)
	}

	// Sort by CIDR block for consistent ordering
	sort.Slice(consolidatedRanges, func(i, j int) bool {
		// Try to parse as IP networks for proper sorting
		_, netA, errA := net.ParseCIDR(consolidatedRanges[i].CIDRBlock)
		_, netB, errB := net.ParseCIDR(consolidatedRanges[j].CIDRBlock)

		if errA != nil || errB != nil {
			// Fall back to string comparison if parsing fails
			return consolidatedRanges[i].CIDRBlock < consolidatedRanges[j].CIDRBlock
		}

		// Compare by network address
		return netA.String() < netB.String()
	})

	log.Printf("[NETWORK-CONSOLIDATION] [INFO] Total unique network ranges found: %d", len(consolidatedRanges))

	// Clear old consolidated network ranges and insert new ones
	_, err = tx.Exec(context.Background(), `DELETE FROM consolidated_network_ranges WHERE scope_target_id = $1`, scopeTargetID)
	if err != nil {
		return nil, fmt.Errorf("failed to delete old consolidated network ranges: %v", err)
	}

	for _, networkRange := range consolidatedRanges {
		_, err = tx.Exec(context.Background(), `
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

	if err = tx.Commit(context.Background()); err != nil {
		return nil, fmt.Errorf("failed to commit transaction: %v", err)
	}
	RecordServerStepDone(context.Background(), scopeTargetID, "company/network-ranges/consolidate")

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
// the port scan reads, unless a scan still holds them.
func dropTrimmedConsolidatedRanges(ctx context.Context, tx pgx.Tx, scopeTargetID string, cidrs []string) error {
	_, err := tx.Exec(ctx, `
		DELETE FROM consolidated_network_ranges c
		WHERE c.scope_target_id = $1 AND c.cidr_block = ANY($2)
		AND NOT EXISTS (
			SELECT 1 FROM intel_network_ranges r JOIN amass_intel_scans s ON r.scan_id = s.scan_id
			WHERE s.scope_target_id = $1 AND s.status = 'success' AND r.cidr_block = c.cidr_block)
		AND NOT EXISTS (
			SELECT 1 FROM metabigor_network_ranges r JOIN metabigor_company_scans s ON r.scan_id = s.scan_id
			WHERE s.scope_target_id = $1 AND s.status = 'success' AND r.cidr_block = c.cidr_block)`,
		scopeTargetID, cidrs)
	if err != nil {
		return fmt.Errorf("remove the trimmed ranges from the consolidated list: %w", err)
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
