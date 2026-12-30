package utils

import (
	"context"
	"fmt"
	"strings"
)

// What has to happen on a Wildcard or a Company target, in order.
//
// Both the advice and the hunt coverage read this list. Content discovery, crawling, parameter
// discovery and the attack tools only work on URL targets, so asking for them here sends an operator
// to steps that cannot run.
type reconStep struct {
	Axis HuntAxis
	// Missing is what does not work until this step has run.
	Missing string
}

func scanTableAxis(key, label, launch string, tables []string, hits string) HuntAxis {
	var done, running []string
	for _, table := range tables {
		done = append(done, `(SELECT count(*) FROM `+table+` WHERE scope_target_id = $1 AND status = 'success')`)
		running = append(running, `(SELECT count(*) FROM `+table+` WHERE scope_target_id = $1 AND status IN ('pending','running'))`)
	}
	return HuntAxis{
		Key: key, VulnClass: "*", Label: label, LaunchHint: launch,
		CompletionProbe: "A row with status='success' for this target in " + strings.Join(tables, " or ") + ".",
		probe: axisProbe{
			key:          key,
			completedSQL: `SELECT ` + strings.Join(done, " + ") + `, (` + hits + `)`,
			runningSQL:   `SELECT ` + strings.Join(running, " + "),
		},
	}
}

func reconSteps(targetType string) []reconStep {
	nuclei := func(workflow string) reconStep {
		return reconStep{
			Axis: scanTableAxis("nuclei", "Nuclei run", `run_`+workflow+`_workflow phase:"nuclei"`, []string{"nuclei_scans"},
				`SELECT count(*) FROM nuclei_scans WHERE scope_target_id = $1 AND status = 'success' AND COALESCE(result,'') NOT IN ('','[]')`),
			Missing: "Known problems and exposed panels on the hosts you found are not reported.",
		}
	}
	switch strings.ToLower(strings.TrimSpace(targetType)) {
	case "wildcard":
		return []reconStep{
			{Axis: scanTableAxis("subdomain_discovery", "Subdomain discovery",
				`run_wildcard_workflow phase:"subdomain_discovery", then phase:"consolidation"`,
				[]string{"amass_scans", "subfinder_scans", "sublist3r_scans", "assetfinder_scans", "gau_scans", "ctl_scans"},
				`SELECT count(*) FROM consolidated_subdomains WHERE scope_target_id = $1`),
				Missing: "Every later step reads the consolidated subdomain list, and it is empty until this has run."},
			{Axis: scanTableAxis("httpx", "Live host check with httpx",
				`run_wildcard_workflow phase:"consolidation", then phase:"httpx"`,
				[]string{"httpx_scans"}, `SELECT count(*) FROM target_urls WHERE scope_target_id = $1`),
				Missing: "Nobody knows which subdomains answer, so there is nothing to look at or scan."},
			{Axis: scanTableAxis("metadata", "Metadata and screenshots of the live hosts",
				`run_wildcard_workflow phase:"metadata"`,
				[]string{"metadata_scans"}, `SELECT count(*) FROM target_urls WHERE scope_target_id = $1 AND findings_json IS NOT NULL`),
				Missing: "There are no technologies, headers or certificates to pick the interesting hosts by."},
			nuclei("wildcard"),
		}
	case "company":
		return []reconStep{
			{Axis: scanTableAxis("network_ranges", "Network range discovery",
				`run_company_workflow phase:"network_discovery", then phase:"consolidate_ranges"`,
				[]string{"amass_intel_scans", "metabigor_company_scans"},
				`SELECT count(*) FROM consolidated_network_ranges WHERE scope_target_id = $1`),
				Missing: "The IP and port scan reads the consolidated network ranges, and there are none until this has run."},
			{Axis: scanTableAxis("ip_port_scan", "IP and port scan of the network ranges",
				`run_company_workflow phase:"ip_port_scan"`,
				[]string{"ip_port_scans"},
				`SELECT count(*) FROM live_web_servers l JOIN ip_port_scans s ON s.scan_id = l.scan_id WHERE s.scope_target_id = $1 AND `+LatestIPPortScanFilter("s")),
				Missing: "Web servers that have an address but no known name stay unseen."},
			{Axis: scanTableAxis("domain_discovery", "Domain discovery",
				`run_scan tool:"ctl_company" (or securitytrails_company, censys_company, shodan_company, github_recon), then run_company_workflow phase:"consolidate_domains"`,
				[]string{"ctl_company_scans", "securitytrails_company_scans", "censys_company_scans", "shodan_company_scans", "github_recon_scans"},
				`SELECT count(*) FROM consolidated_company_domains WHERE scope_target_id = $1`),
				Missing: "The other domains the company owns are unknown, and none of them can become a target."},
			nuclei("company"),
		}
	}
	return nil
}

// reconPromotion is what comes after these steps, on both types.
const reconPromotion = "Add the interesting hosts as URL targets. Crawling, content discovery, parameter " +
	"discovery and the attack tools work on those, and each URL target has its own list of next steps."

func readReconSteps(ctx context.Context, scopeTargetID string, steps []reconStep) map[string]probeOutcome {
	outcomes := map[string]probeOutcome{}
	for _, step := range steps {
		outcomes[step.Axis.Key] = runAxisProbe(ctx, scopeTargetID, step.Axis.probe)
	}
	return outcomes
}

// adviseOnRecon turns the steps that have not finished into advice. The first one is a blocker,
// because the steps after it read what it finds.
func adviseOnRecon(steps []reconStep, outcomes map[string]probeOutcome) []AdvisorFinding {
	var out []AdvisorFinding
	blocked := false
	for _, step := range steps {
		axis := step.Axis
		finding := AdvisorFinding{Step: axis.Key, Pillar: "recon", Action: "Run it: " + axis.LaunchHint + "."}
		switch axisStatus(outcomes[axis.Key]) {
		case AxisCompletedHits, AxisCompletedEmpty:
			continue
		case AxisUnknown:
			finding.Severity, finding.Title = "note", axis.Label+" could not be checked"
			finding.Detail = "The stored runs could not be read, so this says nothing about whether it has run."
			finding.Action = "Check with get_scan_status."
		case AxisRunning:
			finding.Severity, finding.Title = "note", axis.Label+" is still running"
			finding.Detail = step.Missing
			finding.Action = "Wait for it to finish."
			blocked = true
		default:
			finding.Severity, finding.Title = "gap", axis.Label+" has not finished on this target yet"
			finding.Detail = step.Missing
			if !blocked {
				finding.Severity, blocked = "blocker", true
			}
		}
		out = append(out, finding)
	}
	title := "The next work happens on URL targets"
	if len(out) > 0 {
		title = "After these steps, the work moves to URL targets"
	}
	return append(out, AdvisorFinding{Severity: "note", Step: "target-selection", Pillar: "recon", Title: title,
		Detail: fmt.Sprintf("%d of %d recon steps on this target have finished. They find hosts; they do not test them.",
			finishedReconSteps(steps, outcomes), len(steps)),
		Action: reconPromotion})
}

func finishedReconSteps(steps []reconStep, outcomes map[string]probeOutcome) int {
	n := 0
	for _, step := range steps {
		if axisIsComplete(axisStatus(outcomes[step.Axis.Key])) {
			n++
		}
	}
	return n
}

// reconState is the "state" part of the advice for these target types.
func reconState(targetType string, steps []reconStep, outcomes map[string]probeOutcome) map[string]any {
	state := map[string]any{"target_type": targetType}
	for _, step := range steps {
		o := outcomes[step.Axis.Key]
		state[step.Axis.Key] = map[string]any{"status": axisStatus(o), "finished_runs": o.completed,
			"running": o.inFlight, "results": o.hits}
	}
	return state
}
