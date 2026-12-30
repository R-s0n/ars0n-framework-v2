package utils

import (
	"encoding/json"
	"log"
	"net/http"
	"strings"
)

// What each scope target has actually produced, for the Manage Scope Targets table.
//
// The three workflows produce entirely different things, so one set of columns cannot describe them.
// The table used to show Subs / Live / Nuclei / Impact for every row, which are the WILDCARD
// workflow's outputs: a Company row reported 0 subdomains while holding 867 live web servers and 20
// cloud assets, and every URL row read as four zeros while holding a thousand endpoints. Four zeros
// against a target that has been worked on for a week is not a neutral display, it is a wrong one.
//
// So the columns are per type, and the SERVER decides them. The client renders whatever
// `definitions` says, which is the same reason the fuzz options and the triage vocabulary are served
// rather than duplicated: two lists that must agree will eventually not.
//
// Everything here is counted with GROUPED queries, a fixed number of them whatever the target count.
// The modal previously issued three HTTP requests PER TARGET and parsed nuclei's whole JSON report in
// the browser, so eleven targets meant thirty three requests before the table could draw.

// scopeMetricDef is one column.
type scopeMetricDef struct {
	Key   string `json:"key"`
	Label string `json:"label"`
	// Hint is the tooltip. It says where the number comes from, because "Live" meaning two different
	// things on two different rows is exactly what this endpoint exists to stop.
	Hint string `json:"hint"`
	// Emphasis marks the column that answers "is there anything here worth my time". Rendered in the
	// accent colour; everything else is plain.
	Emphasis bool `json:"emphasis,omitempty"`
}

// scopeMetricDefinitions is the contract. Adding a column here and nowhere else is enough.
var scopeMetricDefinitions = map[string][]scopeMetricDef{
	// The Company workflow maps an organisation onto infrastructure: root domains it owns, the ranges
	// it runs on, what it has in cloud, what answers HTTP, and Nuclei findings.
	"Company": {
		{Key: "root_domains", Label: "Root domains", Hint: "Consolidated root domains owned by this company."},
		{Key: "network_ranges", Label: "Network ranges", Hint: "Consolidated ASN and CIDR network ranges."},
		{Key: "cloud_assets", Label: "Cloud assets", Hint: "Cloud assets found in the consolidated attack surface."},
		{Key: "live_servers", Label: "Live web servers", Hint: "Live web servers in the consolidated attack surface.", Emphasis: true},
		{Key: "findings", Label: "Findings", Hint: "Findings from the most recent successful Nuclei scan."},
	},
	// The Wildcard workflow expands a domain into subdomains, finds which answer, and scans them.
	"Wildcard": {
		{Key: "subdomains", Label: "Subdomains", Hint: "Consolidated subdomains discovered across every scraping and brute-force round."},
		{Key: "live_servers", Label: "Live web servers", Hint: "Subdomains that answered httpx and became target URLs."},
		{Key: "findings", Label: "Findings", Hint: "Findings from the most recent successful Nuclei scan."},
		{Key: "impactful", Label: "Impactful findings", Hint: "Those findings rated critical, high or medium.", Emphasis: true},
	},
	// The URL workflow works one host in depth: the domains in its scope, the endpoints it exposes,
	// the parameters it takes, the leads worth testing, the attack-vector surface, and tool findings.
	"URL": {
		{Key: "domains", Label: "Domains", Hint: "The target's own host plus every other host you opened while recording or allowed."},
		{Key: "endpoints", Label: "Endpoints", Hint: "Consolidated endpoints currently in scope, excluding deleted ones."},
		{Key: "parameters", Label: "Parameters", Hint: "Hidden parameters found by Arjun and x8."},
		{Key: "pointers", Label: "Pointers", Hint: "Prioritised leads from the Investigate Attack Vectors pass: the vectors the evidence says are worth testing, and which tool to aim at each.", Emphasis: true},
		{Key: "attack_vectors", Label: "Attack vectors", Hint: "Consolidated attack vectors, summed across every insertion point (query, body, path, header, cookie, fragment)."},
		{Key: "findings", Label: "Findings", Hint: "Findings from the latest completed run of each attack tool."},
	},
}

// GetScopeTargetMetrics answers GET /scope-target-metrics.
func GetScopeTargetMetrics(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	ctx := r.Context()
	allowedIDs, err := AccessibleScopeTargetIDSet(ctx, AuthUserFromContext(ctx))
	if err != nil {
		WriteError(w, http.StatusInternalServerError, "db_error", "Failed checking target visibility")
		return
	}

	metrics := map[string]map[string]int{}
	// Only a target that HAS a number gets one. A missing key and a zero mean different things to the
	// table: nothing recorded yet versus counted and none.
	add := func(id, key string, n int) {
		if id == "" {
			return
		}
		if allowedIDs != nil && !allowedIDs[id] {
			return
		}
		if metrics[id] == nil {
			metrics[id] = map[string]int{}
		}
		metrics[id][key] += n
	}

	// countInto runs one grouped query and files the result under key.
	countInto := func(key, query string) {
		rows, err := dbPool.Query(ctx, query)
		if err != nil {
			// A table that does not exist yet is not an error worth failing the whole table over: the
			// column simply reads as nothing recorded.
			log.Printf("[WARN] scope target metrics (%s): %v", key, err)
			return
		}
		defer rows.Close()
		for rows.Next() {
			var id string
			var n int
			if rows.Scan(&id, &n) == nil {
				add(id, key, n)
			}
		}
	}

	countInto("root_domains",
		`SELECT scope_target_id::text, count(*) FROM consolidated_company_domains GROUP BY 1`)
	countInto("network_ranges",
		`SELECT scope_target_id::text, count(*) FROM consolidated_network_ranges GROUP BY 1`)
	countInto("subdomains",
		`SELECT scope_target_id::text, count(*) FROM consolidated_subdomains GROUP BY 1`)
	// For a Wildcard target the live web servers ARE the target URLs: httpx results are promoted into
	// that table, which is also what the workflow's own Live Web Servers count reads.
	countInto("live_servers",
		`SELECT scope_target_id::text, count(*) FROM target_urls
		 WHERE NOT COALESCE(no_longer_live, false) GROUP BY 1`)
	countInto("endpoints",
		`SELECT scope_target_id::text, count(*) FROM consolidated_url_endpoints
		 WHERE deleted_at IS NULL GROUP BY 1`)
	countInto("parameters",
		`SELECT scope_target_id::text, count(*) FROM parameter_enumeration_results GROUP BY 1`)
	// Attack vectors: one request carrying user-controlled input. Counting the rows is the sum across
	// every insertion point (query, body, path, header, cookie, fragment), which is the one surface
	// figure the Consolidate Attack Vectors card headlines.
	countInto("attack_vectors",
		`SELECT scope_target_id::text, count(*) FROM attack_vectors
		 WHERE deleted_at IS NULL GROUP BY 1`)
	// Hosts the operator opened while recording or allowed. The target's own host is added per URL target
	// below, so the Domains column always starts at 1.
	countInto("domains",
		`SELECT id::text, count(*) FROM (
			SELECT scope_target_id AS id, lower(host) AS host FROM scope_target_scope_hosts WHERE in_scope
			UNION
			SELECT c.scope_target_id, capture_host(c.url) FROM manual_crawl_captures c
			 WHERE c.page_opened AND NOT COALESCE(c.is_direct, FALSE)
			   AND NOT EXISTS (SELECT 1 FROM scope_target_scope_hosts h
			                    WHERE h.scope_target_id = c.scope_target_id AND lower(h.host) = capture_host(c.url) AND NOT h.in_scope)
		 ) hosts GROUP BY 1`)

	// A Company target's live servers and cloud assets come from the consolidated attack surface
	// rather than from target_urls, which is why one "Live Servers" column cannot be one query.
	if rows, err := dbPool.Query(ctx, `
		SELECT scope_target_id::text, asset_type, count(*)
		FROM consolidated_attack_surface_assets GROUP BY 1, 2`); err == nil {
		defer rows.Close()
		for rows.Next() {
			var id, assetType string
			var n int
			if rows.Scan(&id, &assetType, &n) != nil {
				continue
			}
			switch assetType {
			case "live_web_server":
				add(id, "live_servers", n)
			case "cloud_asset":
				add(id, "cloud_assets", n)
			}
		}
	} else {
		log.Printf("[WARN] scope target metrics (attack surface): %v", err)
	}

	// Nuclei stores its report as a JSON array in a TEXT column, so the counting happens here rather
	// than in SQL: a malformed report must cost that one target its number and nothing else.
	// DISTINCT ON takes only the most recent scan that saved results, which is the one the workflow
	// displays. A cancelled scan keeps what it found before it stopped.
	if rows, err := dbPool.Query(ctx, `
		SELECT DISTINCT ON (scope_target_id) scope_target_id::text, result
		FROM nuclei_scans
		WHERE status IN ('success', 'cancelled') AND result IS NOT NULL AND result <> ''
		ORDER BY scope_target_id, created_at DESC`); err == nil {
		defer rows.Close()
		for rows.Next() {
			var id, result string
			if rows.Scan(&id, &result) != nil {
				continue
			}
			total, impactful := nucleiSeverityCounts(result)
			add(id, "findings", total)
			add(id, "impactful", impactful)
		}
	} else {
		log.Printf("[WARN] scope target metrics (nuclei): %v", err)
	}

	// URL attack-tool findings: sum the finding_count of the latest completed vector_scans row
	// per (scope_target_id, tool), matching the URL Overview "Tool findings" tile (1.12.8).
	countInto("findings", `
		SELECT scope_target_id::text, sum(finding_count)::int
		FROM (
			SELECT DISTINCT ON (scope_target_id, tool)
				scope_target_id,
				COALESCE(finding_count, 0) AS finding_count
			FROM vector_scans
			WHERE status = 'completed'
			ORDER BY scope_target_id, tool, created_at DESC
		) t
		GROUP BY 1`)

	// URL-target-only metrics, one pass over the URL targets.
	//
	// Domains always counts the direct domain itself, so every URL target starts at 1 and the adjacent
	// in-scope hosts counted above add to it; a target with no adjacent hosts still reads 1 rather than
	// a dash. Pointers are built the same way the Pointers modal builds them, per target, because they
	// are derived and ranked from several sources (reflection probes, vector findings, triage) rather
	// than stored in one table, so there is no grouped query for them.
	if rows, err := dbPool.Query(ctx, `SELECT id::text FROM scope_targets WHERE type = 'URL'`); err == nil {
		var urlIDs []string
		for rows.Next() {
			var id string
			if rows.Scan(&id) == nil {
				urlIDs = append(urlIDs, id)
			}
		}
		rows.Close()
		for _, id := range urlIDs {
			if allowedIDs != nil && !allowedIDs[id] {
				continue
			}
			add(id, "domains", 1) // the target's own domain
			if pointers, _, perr := buildPointers(ctx, id); perr == nil {
				add(id, "pointers", len(pointers))
			} else {
				log.Printf("[WARN] scope target metrics (pointers %s): %v", id, perr)
			}
		}
	} else {
		log.Printf("[WARN] scope target metrics (url targets): %v", err)
	}

	latestRuns := QueryLatestRunsByTarget(ctx, allowedIDs)

	changes := map[string]*TargetAssetChanges{}
	if rows, err := dbPool.Query(ctx, `SELECT id::text, type FROM scope_targets WHERE type IN ('Company', 'Wildcard')`); err == nil {
		var changeIDs []string
		changeTypes := make(map[string]string)
		for rows.Next() {
			var id, typ string
			if rows.Scan(&id, &typ) == nil {
				if allowedIDs != nil && !allowedIDs[id] {
					continue
				}
				changeIDs = append(changeIDs, id)
				changeTypes[id] = typ
			}
		}
		rows.Close()
		if len(changeIDs) > 0 {
			if batch, berr := LoadAssetProgressBatch(ctx, changeIDs); berr == nil {
				for _, id := range changeIDs {
					if ch := batch.TargetChanges(id, changeTypes[id]); ch != nil {
						changes[id] = ch
					}
				}
			} else {
				log.Printf("[WARN] scope target metrics (asset changes): %v", berr)
			}
		}
	} else {
		log.Printf("[WARN] scope target metrics (asset change targets): %v", err)
	}

	json.NewEncoder(w).Encode(map[string]interface{}{
		"metrics":     metrics,
		"definitions": scopeMetricDefinitions,
		"latest_runs": latestRuns,
		"changes":     changes,
	})
}

// nucleiSeverityCounts reads a nuclei report and returns how many findings it holds and how many of
// those are worth acting on. Critical, high and medium, matching the workflow's own Impactful card:
// low and info are overwhelmingly TLS and header advice, and counting them as impact makes the number
// stop meaning anything.
func nucleiSeverityCounts(result string) (total, impactful int) {
	var findings []struct {
		Info struct {
			Severity string `json:"severity"`
		} `json:"info"`
	}
	if json.Unmarshal([]byte(result), &findings) != nil {
		return 0, 0
	}
	for _, f := range findings {
		total++
		switch strings.ToLower(strings.TrimSpace(f.Info.Severity)) {
		case "critical", "high", "medium":
			impactful++
		}
	}
	return total, impactful
}
