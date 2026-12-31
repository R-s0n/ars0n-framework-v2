package utils

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/gorilla/mux"
	"github.com/jackc/pgx/v5"
)

type wildcardCandidatesRunInfo struct {
	ScanID         string `json:"scan_id"`
	Status         string `json:"status"`
	FinishedAt     string `json:"finished_at,omitempty"`
	RecordsMissing int    `json:"records_missing"`
	Legacy         bool   `json:"legacy,omitempty"`
	ProgressDone   int    `json:"progress_done,omitempty"`
	ProgressTotal  int    `json:"progress_total,omitempty"`
	ProgressLabel  string `json:"progress_label,omitempty"`
	ProgressItem   string `json:"progress_item,omitempty"`
	Note           string `json:"note,omitempty"`
}

type wildcardCandidatesConfirmedInfo struct {
	Domain string `json:"domain"`
	ByUser bool   `json:"by_user"`
}

type wildcardCandidatesResponse struct {
	Confirmed              *wildcardCandidatesConfirmedInfo `json:"confirmed"`
	Suggestions            []WildcardCandidateSuggestion    `json:"suggestions"`
	Run                    *wildcardCandidatesRunInfo       `json:"run"`
	Counts                 WildcardCandidateCounts          `json:"counts"`
	Answers                map[string]int                   `json:"answers"`
	NeedsCertificateSearch bool                             `json:"needs_certificate_search"`
	Domains                []WildcardCandidateDomain        `json:"domains"`
}

// HandleGetWildcardCandidates serves GET /scopetarget/{id}/wildcard-candidates (Company targets only).
// It joins today's consolidated root domains with the newest Investigate run, CTL certificate data,
// Shodan match reasons, consolidated network ranges, and accessible Wildcard targets, then evaluates
// ownership and points purely in companyOwnership.go.
func HandleGetWildcardCandidates(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	scopeTargetID := strings.TrimSpace(mux.Vars(r)["id"])
	if _, err := uuid.Parse(scopeTargetID); err != nil {
		http.Error(w, "Invalid scope target ID", http.StatusBadRequest)
		return
	}

	var targetType, companyName string
	err := dbPool.QueryRow(ctx,
		`SELECT type, scope_target FROM scope_targets WHERE id = $1::uuid`,
		scopeTargetID).Scan(&targetType, &companyName)
	if errors.Is(err, pgx.ErrNoRows) {
		http.Error(w, "Scope target not found", http.StatusNotFound)
		return
	}
	if err != nil {
		log.Printf("[WILDCARD-CANDIDATES] lookup target %s: %v", scopeTargetID, err)
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}
	if !strings.EqualFold(targetType, "Company") {
		http.Error(w, "Wildcard candidates are only available for Company targets", http.StatusBadRequest)
		return
	}

	resp, err := buildWildcardCandidatesResponse(ctx, scopeTargetID, companyName)
	if err != nil {
		log.Printf("[WILDCARD-CANDIDATES] build response for %s: %v", scopeTargetID, err)
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(resp)
}

func buildWildcardCandidatesResponse(ctx context.Context, scopeTargetID, companyName string) (*wildcardCandidatesResponse, error) {
	// 1. Current consolidated root domains.
	domRows, err := dbPool.Query(ctx, `
		SELECT domain, COALESCE(source, '')
		FROM consolidated_company_domains
		WHERE scope_target_id = $1::uuid
		ORDER BY domain ASC`, scopeTargetID)
	if err != nil {
		return nil, err
	}
	var consolidated []string
	fallbackSource := map[string]string{}
	for domRows.Next() {
		var d, src string
		if domRows.Scan(&d, &src) == nil {
			d = strings.ToLower(strings.TrimSpace(d))
			if d != "" {
				consolidated = append(consolidated, d)
				fallbackSource[d] = src
			}
		}
	}
	domRows.Close()

	// 2. All sources per domain (from live sources, with consolidated.source fallback).
	foundBy := map[string][]string{}
	if srcMap, _, _, serr := CollectCompanyRootDomainsWithSources(ctx, dbPool, scopeTargetID); serr == nil {
		for dom, srcs := range srcMap {
			foundBy[strings.ToLower(dom)] = srcs
		}
	}
	for _, d := range consolidated {
		if len(foundBy[d]) == 0 && fallbackSource[d] != "" {
			foundBy[d] = []string{fallbackSource[d]}
		}
	}

	// 3. Newest finished CTL company scan (result lines + certificates JSONB).
	var ctlRawResult string
	var ctlCerts map[string][]CTLCertificateSummary
	var hasCTLCerts bool
	var ctlResultNull sql.NullString
	var ctlCertsRaw []byte
	if err := dbPool.QueryRow(ctx, `
		SELECT result, certificates
		FROM ctl_company_scans
		WHERE scope_target_id = $1::uuid AND status IN ('success', 'completed')
		ORDER BY created_at DESC
		LIMIT 1`, scopeTargetID).Scan(&ctlResultNull, &ctlCertsRaw); err == nil {
		ctlRawResult = ctlResultNull.String
		if len(ctlCertsRaw) > 0 {
			var parsed map[string][]CTLCertificateSummary
			if json.Unmarshal(ctlCertsRaw, &parsed) == nil && len(parsed) > 0 {
				ctlCerts = parsed
				hasCTLCerts = true
			}
		}
	}

	// 4. Newest finished Shodan company scan (result.found map).
	shodanFound := map[string][]ShodanFoundReason{}
	var shodanResultNull sql.NullString
	if err := dbPool.QueryRow(ctx, `
		SELECT result
		FROM shodan_company_scans
		WHERE scope_target_id = $1::uuid AND status IN ('success', 'completed') AND result IS NOT NULL
		ORDER BY created_at DESC
		LIMIT 1`, scopeTargetID).Scan(&shodanResultNull); err == nil && shodanResultNull.String != "" {
		var parsed struct {
			Found map[string][]ShodanFoundReason `json:"found"`
		}
		if json.Unmarshal([]byte(shodanResultNull.String), &parsed) == nil && len(parsed.Found) > 0 {
			for k, v := range parsed.Found {
				shodanFound[strings.ToLower(strings.TrimSpace(k))] = v
			}
		}
	}

	// 5. Consolidated network ranges for Rule 2 (own network proof).
	var netRanges []WildcardCandidateNetworkRange
	if nrRows, nerr := dbPool.Query(ctx, `
		SELECT cidr_block, COALESCE(organization, '')
		FROM consolidated_network_ranges
		WHERE scope_target_id = $1::uuid`, scopeTargetID); nerr == nil {
		for nrRows.Next() {
			var r WildcardCandidateNetworkRange
			if nrRows.Scan(&r.CIDR, &r.Organization) == nil {
				netRanges = append(netRanges, r)
			}
		}
		nrRows.Close()
	}

	// 6. Accessible Wildcard scope targets so rows show whether a target already exists.
	existingTargets := map[string]string{}
	allowedIDs, err := AccessibleScopeTargetIDSet(ctx, AuthUserFromContext(ctx))
	if err != nil {
		return nil, err
	}
	if wtRows, werr := dbPool.Query(ctx, `
		SELECT id::text, scope_target, COALESCE(parent_id::text, '')
		FROM scope_targets
		WHERE type = 'Wildcard'
		ORDER BY CASE WHEN parent_id = $1::uuid THEN 0 ELSE 1 END, created_at ASC`,
		scopeTargetID); werr == nil {
		for wtRows.Next() {
			var id, rawTarget, parentID string
			if wtRows.Scan(&id, &rawTarget, &parentID) != nil {
				continue
			}
			if allowedIDs != nil && !allowedIDs[id] {
				continue
			}
			bare := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(rawTarget), "*."))
			if bare != "" && existingTargets[bare] == "" {
				existingTargets[bare] = id
			}
		}
		wtRows.Close()
	}

	// 7. Newest Investigate run with results (preferring finished/cancelled with results; falling
	// back to the latest pending/running/error row if no finished run exists yet).
	type scanRow struct {
		scanID        string
		status        string
		result        sql.NullString
		confirmedRaw  []byte
		stderr        sql.NullString
		createdAt     time.Time
		finishedAt    *time.Time
		progressDone  sql.NullInt32
		progressTotal sql.NullInt32
		progressLabel sql.NullString
		progressItem  sql.NullString
	}
	loadScanRow := func(where string) (*scanRow, error) {
		var row scanRow
		err := dbPool.QueryRow(ctx, `
			SELECT scan_id::text, status, result, confirmed, stderr, created_at, finished_at,
			       progress_done, progress_total, progress_label, progress_item
			FROM investigate_scans
			WHERE scope_target_id = $1::uuid `+where+`
			ORDER BY created_at DESC
			LIMIT 1`, scopeTargetID).Scan(
			&row.scanID, &row.status, &row.result, &row.confirmedRaw, &row.stderr,
			&row.createdAt, &row.finishedAt,
			&row.progressDone, &row.progressTotal, &row.progressLabel, &row.progressItem,
		)
		if err != nil {
			return nil, err
		}
		return &row, nil
	}

	activeRun, _ := loadScanRow(`AND status IN ('pending', 'running')`)
	finishedRun, _ := loadScanRow(`AND status IN ('success', 'cancelled') AND result IS NOT NULL`)
	chosenRun := finishedRun
	if chosenRun == nil {
		chosenRun = activeRun
	}
	if chosenRun == nil {
		chosenRun, _ = loadScanRow(``)
	}

	var confirmed *InvestigateConfirmed
	var invResults []InvestigateResult
	if chosenRun != nil {
		if len(chosenRun.confirmedRaw) > 0 {
			var parsed InvestigateConfirmed
			if json.Unmarshal(chosenRun.confirmedRaw, &parsed) == nil && parsed.Domain != "" {
				confirmed = &parsed
			}
		}
		if chosenRun.result.Valid && strings.TrimSpace(chosenRun.result.String) != "" {
			_ = json.Unmarshal([]byte(chosenRun.result.String), &invResults)
		}
	}

	computed := EvaluateWildcardCandidates(WildcardCandidatesInput{
		CompanyName:        companyName,
		Confirmed:          confirmed,
		Consolidated:       consolidated,
		InvestigateResults: invResults,
		CTLRawResult:       ctlRawResult,
		CTLCertificates:    ctlCerts,
		NetworkRanges:      netRanges,
		FoundBy:            foundBy,
		ShodanFound:        shodanFound,
		ExistingTargets:    existingTargets,
		NowYear:            time.Now().UTC().Year(),
	})

	resp := &wildcardCandidatesResponse{
		Suggestions:            computed.Suggestions,
		Counts:                 computed.Counts,
		Answers:                computed.Answers,
		NeedsCertificateSearch: !hasCTLCerts,
		Domains:                computed.Domains,
	}
	if confirmed != nil && confirmed.Domain != "" {
		resp.Confirmed = &wildcardCandidatesConfirmedInfo{
			Domain: confirmed.Domain,
			ByUser: confirmed.ByUser,
		}
	}
	// If a live scan is running right now, expose its progress in run while still keeping the
	// classified results from the previous finished run visible until it completes.
	metaRun := chosenRun
	if activeRun != nil && finishedRun == nil {
		metaRun = activeRun
	}
	if metaRun != nil {
		ri := &wildcardCandidatesRunInfo{
			ScanID:         metaRun.scanID,
			Status:         metaRun.status,
			RecordsMissing: computed.RecordsMissing,
			Legacy:         computed.LegacyRun,
			Note:           strings.TrimSpace(metaRun.stderr.String),
		}
		if metaRun.finishedAt != nil && !metaRun.finishedAt.IsZero() {
			ri.FinishedAt = metaRun.finishedAt.UTC().Format(time.RFC3339)
		} else if metaRun.status == "success" || metaRun.status == "cancelled" {
			ri.FinishedAt = metaRun.createdAt.UTC().Format(time.RFC3339)
		}
		if metaRun.progressDone.Valid {
			ri.ProgressDone = int(metaRun.progressDone.Int32)
		}
		if metaRun.progressTotal.Valid {
			ri.ProgressTotal = int(metaRun.progressTotal.Int32)
		}
		if metaRun.progressLabel.Valid {
			ri.ProgressLabel = metaRun.progressLabel.String
		}
		if metaRun.progressItem.Valid {
			ri.ProgressItem = metaRun.progressItem.String
		}
		resp.Run = ri
	}

	return resp, nil
}
