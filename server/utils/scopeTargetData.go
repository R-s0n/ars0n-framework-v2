package utils

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"strings"

	"github.com/google/uuid"
	"github.com/gorilla/mux"
	"github.com/jackc/pgx/v5"
)

func existsQuery(ctx context.Context, sql string, args ...any) (bool, error) {
	var ok bool
	if err := dbPool.QueryRow(ctx, sql, args...).Scan(&ok); err != nil {
		return false, err
	}
	return ok, nil
}

// ComputeScopeTargetData evaluates the presence of each workflow dependency key for one target.
func ComputeScopeTargetData(ctx context.Context, scopeTargetID string, targetType string) (map[string]bool, error) {
	result := make(map[string]bool)

	switch strings.ToLower(strings.TrimSpace(targetType)) {
	case "company":
		var err error
		if result["network_ranges"], err = existsQuery(ctx,
			`SELECT EXISTS (SELECT 1 FROM consolidated_network_ranges WHERE scope_target_id = $1)`,
			scopeTargetID); err != nil {
			return nil, err
		}

		if result["raw_network_ranges"], err = existsQuery(ctx,
			`SELECT (
				EXISTS (
					SELECT 1 FROM intel_network_ranges inr
					JOIN amass_intel_scans ais ON inr.scan_id = ais.scan_id
					WHERE ais.scope_target_id = $1 AND `+LatestFinishedScanFilter("amass_intel_scans", "ais")+`
				) OR EXISTS (
					SELECT 1 FROM metabigor_network_ranges mnr
					JOIN metabigor_company_scans mcs ON mnr.scan_id = mcs.scan_id
					WHERE mcs.scope_target_id = $1 AND `+LatestFinishedScanFilter("metabigor_company_scans", "mcs")+`
				)
			)`,
			scopeTargetID); err != nil {
			return nil, err
		}

		if result["onprem_live_web_servers"], err = existsQuery(ctx,
			`SELECT EXISTS (
				SELECT 1 FROM live_web_servers lws
				JOIN ip_port_scans ips ON lws.scan_id = ips.scan_id
				WHERE ips.scope_target_id = $1 AND `+LatestIPPortScanFilter("ips")+`
			)`,
			scopeTargetID); err != nil {
			return nil, err
		}

		domains, err := CollectCompanyRootDomains(ctx, dbPool, scopeTargetID)
		if err != nil {
			return nil, err
		}
		result["root_domains"] = len(domains) > 0

		if result["consolidated_root_domains"], err = existsQuery(ctx,
			`SELECT EXISTS (SELECT 1 FROM consolidated_company_domains WHERE scope_target_id = $1)`,
			scopeTargetID); err != nil {
			return nil, err
		}

		if result["attack_surface_assets"], err = existsQuery(ctx,
			`SELECT EXISTS (SELECT 1 FROM consolidated_attack_surface_assets WHERE scope_target_id = $1)`,
			scopeTargetID); err != nil {
			return nil, err
		}

	case "wildcard":
		var err error
		if result["brute_force_results"], err = existsQuery(ctx,
			`SELECT (
				EXISTS (
					SELECT 1 FROM shuffledns_scans
					WHERE scope_target_id = $1 AND status = 'success'
					  AND NULLIF(BTRIM(COALESCE(result, '')), '') IS NOT NULL
				) OR EXISTS (
					SELECT 1 FROM shufflednscustom_scans
					WHERE scope_target_id = $1 AND status = 'success'
					  AND NULLIF(BTRIM(COALESCE(result, '')), '') IS NOT NULL
				) OR EXISTS (
					SELECT 1 FROM cewl_scans
					WHERE scope_target_id = $1 AND status = 'success'
					  AND NULLIF(BTRIM(COALESCE(result, '')), '') IS NOT NULL
				)
			)`,
			scopeTargetID); err != nil {
			return nil, err
		}

		if result["crawl_results"], err = existsQuery(ctx,
			`SELECT (
				EXISTS (
					SELECT 1 FROM gospider_scans
					WHERE scope_target_id = $1 AND status = 'success'
					  AND NULLIF(BTRIM(COALESCE(result, '')), '') IS NOT NULL
				) OR EXISTS (
					SELECT 1 FROM subdomainizer_scans
					WHERE scope_target_id = $1 AND status = 'success'
					  AND NULLIF(BTRIM(COALESCE(result, '')), '') IS NOT NULL
				)
			)`,
			scopeTargetID); err != nil {
			return nil, err
		}

		var hasLive bool
		err = dbPool.QueryRow(ctx,
			`SELECT NULLIF(BTRIM(COALESCE(result, '')), '') IS NOT NULL
			   FROM httpx_scans
			  WHERE scope_target_id = $1 AND status IN ('success', 'completed')
			  ORDER BY created_at DESC
			  LIMIT 1`,
			scopeTargetID).Scan(&hasLive)
		if errors.Is(err, pgx.ErrNoRows) {
			hasLive = false
		} else if err != nil {
			return nil, err
		}
		result["live_web_servers"] = hasLive

	case "url":
		var err error
		if result["valid_endpoints"], err = existsQuery(ctx,
			`SELECT EXISTS (SELECT 1 FROM consolidated_url_endpoints WHERE `+ParamEnumEligibility+`)`,
			scopeTargetID); err != nil {
			return nil, err
		}

		if result["attack_vectors"], err = existsQuery(ctx,
			`SELECT EXISTS (SELECT 1 FROM attack_vectors WHERE scope_target_id = $1 AND deleted_at IS NULL)`,
			scopeTargetID); err != nil {
			return nil, err
		}
	}

	return result, nil
}

// HandleGetScopeTargetData handles GET /scopetarget/{id}/data.
// Returns boolean flags indicating which workflow inputs currently exist for the target.
func HandleGetScopeTargetData(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(mux.Vars(r)["id"])
	if _, err := uuid.Parse(id); err != nil {
		http.Error(w, "Invalid scope target ID", http.StatusBadRequest)
		return
	}

	var targetType string
	err := dbPool.QueryRow(r.Context(), `SELECT type FROM scope_targets WHERE id = $1`, id).Scan(&targetType)
	if errors.Is(err, pgx.ErrNoRows) {
		http.Error(w, "Scope target not found", http.StatusNotFound)
		return
	}
	if err != nil {
		log.Printf("[SCOPE-DATA] Failed to look up scope target %s: %v", id, err)
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}

	data, err := ComputeScopeTargetData(r.Context(), id, targetType)
	if err != nil {
		log.Printf("[SCOPE-DATA] Failed to evaluate data for scope target %s (%s): %v", id, targetType, err)
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(data)
}
