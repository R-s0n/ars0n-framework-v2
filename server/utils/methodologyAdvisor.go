package utils

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"sort"
	"strings"

	"github.com/gorilla/mux"
)

// WHAT TO DO NEXT ON THIS TARGET, decided from the target's actual data.
//
// The other methodology endpoints answer "how does this step work". This one answers the question an
// operator actually has, which is "what should I do right now", and it answers it by looking at what
// has and has not happened on this specific target rather than by reciting the workflow.
//
// WHY IT EXISTS. Static guidance did not prevent the failure it was written for. On the reference
// engagement a fuzzing flow of ten steps was built, every step fuzzed parameters, headers or cookies
// on endpoints that were already known, and content discovery at the web root never ran. Nothing in
// the framework said so. Every card reported success, every scan completed, and the access-bypass
// section had zero targets as a downstream consequence that surfaced days later.
//
// A checklist nobody reads cannot fix that. A check that looks at the database and says "you have 24
// query vectors and 0 path vectors, and no content discovery has ever run on this target" can.
//
// THE VOCABULARY IS rs0n's, deliberately. This framework is an implementation of the methodology from
// the DEFCON 32 Bug Bounty Village workshop, and its central data structure is that methodology's
// definition made literal: an Injection Attack Vector is the unique combination of HTTP verb,
// domain:port, endpoint and injection point, which is exactly the identity attack_vectors keys on.
// Using different words for the same idea would make the framework harder to learn, not easier.

// AdvisorFinding is one thing worth doing, or one thing worth knowing, about this target now.
type AdvisorFinding struct {
	// Severity of the ADVICE, not of a vulnerability: blocker, gap, or note.
	//
	// blocker means a later step cannot work until this is done. gap means work that is quietly
	// missing. note is context worth having.
	Severity string `json:"severity"`
	Step     string `json:"step"`
	Title    string `json:"title"`
	// Detail states the measured fact first and the consequence second, because the fact is what makes
	// the advice credible.
	Detail string `json:"detail"`
	Action string `json:"action"`
	// Pillar is which of the four the work belongs to: recon, injection, logic, cloud.
	Pillar string `json:"pillar"`
}

// GetTargetAdvice answers GET /methodology/{scope_target_id}/advice.
func GetTargetAdvice(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	scopeTargetID := mux.Vars(r)["scope_target_id"]
	ctx := context.Background()

	var state any
	var findings []AdvisorFinding
	targetType := readTargetType(ctx, scopeTargetID)
	if steps := reconSteps(targetType); len(steps) > 0 {
		outcomes := readReconSteps(ctx, scopeTargetID, steps)
		state, findings = reconState(targetType, steps, outcomes), adviseOnRecon(steps, outcomes)
	} else {
		urlState := readTargetState(ctx, scopeTargetID)
		state, findings = urlState, adviseOnState(urlState)
	}

	// Blockers first, then gaps, then notes. An operator reads the top of a list.
	rank := map[string]int{"blocker": 0, "gap": 1, "note": 2}
	sort.SliceStable(findings, func(i, j int) bool {
		return rank[findings[i].Severity] < rank[findings[j].Severity]
	})

	json.NewEncoder(w).Encode(map[string]any{
		"state":   state,
		"advice":  findings,
		"blocked": countSeverity(findings, "blocker"),
		"gaps":    countSeverity(findings, "gap"),
		"principle": "Ebb and flow. Work through the recon steps until you have three to five attack vectors that " +
			"are worth testing, and test them. When you get stuck, write down where you are and go back " +
			"to an earlier recon step to find more of the attack surface. Then choose three to five new " +
			"attack vectors and start again.",
		"source": "The words follow the workshop of rs0n at the DEFCON 32 Bug Bounty Village. An injection " +
			"attack vector is the unique combination of the HTTP method, the domain and port, the " +
			"endpoint and the insertion point. A logic attack vector is a mechanism that is too complex, " +
			"a database query with an id from the request, fine-grained access control or a hacky " +
			"implementation.",
	})
}

// TargetState is what has measurably happened on this target.
type TargetState struct {
	CrawlCaptures     int            `json:"manual_crawl_captures"`
	Endpoints         int            `json:"discovered_endpoints"`
	Vectors           int            `json:"attack_vectors"`
	VectorsByPoint    map[string]int `json:"attack_vectors_by_insertion_point"`
	FuzzFlows         int            `json:"fuzz_flows"`
	ContentDiscovery  int            `json:"content_discovery_flows"`
	FuzzRuns          int            `json:"fuzz_runs"`
	DeniedEndpoints   int            `json:"denied_endpoints_401_403"`
	VectorScans       int            `json:"vector_scans"`
	UnverifiedScans   int            `json:"unverified_scans"`
	Findings          int            `json:"vector_findings"`
	Threats           int            `json:"threat_model_entries"`
	Mechanisms        int            `json:"documented_mechanisms"`
	ActiveCredentials int            `json:"active_session_tokens"`
	// FragmentsObserved is how many times this target was actually seen carrying a URL fragment: a
	// captured URL with a hash in it, or an endpoint consolidation recognised as a client route.
	//
	// It exists so the advisor can tell an empty fragment count that is a GAP from one that is the
	// TRUTH. Every other insertion point is discoverable: a crawler, an archive or a parameter miner
	// can find a query, header, cookie, body or path input. A fragment never reaches the server, so
	// nothing can discover one, and an application using history routing rather than hash routing
	// genuinely has none. Without this number the advisor raised the same gap on every such target
	// and told the operator to hand-write vectors for routes that do not exist, which is how an
	// advisory stops being read. -1 means the check could not be run, and an unknown is never advice.
	FragmentsObserved int `json:"observed_fragments"`
	// WaitingHosts are the hosts of the target's own domain that endpoints were found on and that nobody
	// decided about. The other counts leave out what is not in scope, because no tool can work on it.
	WaitingHosts []string `json:"hosts_waiting_for_a_decision,omitempty"`
	// Unreadable names the checks that could not be run at all. A count of -1 means unknown, and the
	// advisor must never turn an unknown into advice: telling an operator to do work they have already
	// done is how an advisory gets ignored, and being ignored is the only way this feature can fail.
	Unreadable []string `json:"unreadable_checks,omitempty"`
}

func readTargetState(ctx context.Context, id string) TargetState {
	s := TargetState{VectorsByPoint: map[string]int{}}

	// A FAILED QUERY IS NOT A ZERO, and this helper used to say it was.
	//
	// The first version returned 0 on any error, which meant a typo in a table name produced "this
	// target has no mechanisms documented" rather than "I could not tell". It was caught immediately
	// because it advised a target with 17 documented mechanisms to go and document some, but a subtler
	// version of the same mistake would have produced confident advice built on nothing. That is the
	// exact fail-open pattern this whole advisor exists to detect in other people's tools, reproduced
	// here in a helper, which is a fair reminder of how easy it is.
	//
	// Unreadable counts are collected and reported, so the caller can tell the difference between a
	// step that has not happened and a check that did not work.
	one := func(label, q string) int {
		var n int
		if err := dbPool.QueryRow(ctx, q, id).Scan(&n); err != nil {
			log.Printf("[ADVISOR] could not read %s: %v", label, err)
			s.Unreadable = append(s.Unreadable, label)
			return -1
		}
		return n
	}
	scope := LoadScanScope(id)
	inScope := func(hostColumn string) string { return " AND " + scope.InScopeHostSQL(hostColumn) }
	const endpointHost = `capture_host(COALESCE(NULLIF(observed_url,''), url))`
	s.CrawlCaptures = one("manual_crawl_captures", `SELECT count(*) FROM manual_crawl_captures WHERE scope_target_id = $1`)
	s.Endpoints = one("consolidated_url_endpoints", `SELECT count(*) FROM consolidated_url_endpoints WHERE scope_target_id = $1`+inScope(endpointHost))
	s.Vectors = one("attack_vectors", `SELECT count(*) FROM attack_vectors WHERE scope_target_id = $1 AND deleted_at IS NULL`+inScope("domain"))
	s.FuzzFlows = one("fuzz_flows", `SELECT count(*) FROM fuzz_flows WHERE scope_target_id = $1`)
	s.ContentDiscovery = one("content_discovery_flows", `SELECT count(*) FROM fuzz_flows WHERE scope_target_id = $1
	                          AND purpose = 'content-discovery'`)
	s.FuzzRuns = one("fuzz_runs", `SELECT count(*) FROM fuzz_runs WHERE scope_target_id = $1`)
	// COUNTED FROM THE SAME PLACE THE BYPASS SECTION OFFERS THEM, not from the curated table.
	//
	// The first version counted access_bypass_targets, which is written only by RecordDeniedEndpoint
	// during endpoint discovery. On a target whose 401s and 403s were observed by endpoint VALIDATION
	// instead, that table is empty while manage_access_bypass happily offers four denied endpoints, so
	// the advisor told an operator to go and do work whose input already existed. Two tools disagreeing
	// about the same target is how an advisory loses its credibility, and it was caught within a day.
	//
	// This union mirrors DeniedEndpoints. It is deliberately duplicated as a count rather than
	// refactored to share code, because this only needs to know whether the section has anything to work on.
	s.DeniedEndpoints = one("denied_endpoints", `
		WITH found AS (
			SELECT url, status_code FROM discovered_endpoints
			 WHERE scope_target_id = $1 AND url <> '' AND status_code IN (401,403)
			UNION ALL
			SELECT url, http_status FROM endpoint_validation_results
			 WHERE scope_target_id = $1 AND url <> '' AND http_status IN (401,403)
			UNION ALL
			SELECT url, status_code FROM manual_crawl_captures
			 WHERE scope_target_id = $1 AND url <> '' AND status_code IN (401,403)
			UNION ALL
			SELECT url, status_code FROM access_bypass_targets
			 WHERE scope_target_id = $1 AND deleted_at IS NULL AND status_code IN (401,403)
		)
		SELECT count(DISTINCT url) FROM found WHERE TRUE`+inScope("capture_host(url)"))
	s.VectorScans = one("vector_scans", `SELECT count(*) FROM vector_scans WHERE scope_target_id = $1`)
	s.UnverifiedScans = one("unverified_scans", `SELECT count(*) FROM vector_scans s
	                         WHERE scope_target_id = $1 AND `+vectorVerdictSQL("s")+
		` IN ('`+verdictUnverified+`', '`+verdictNothingTested+`')`)
	s.Findings = one("vector_findings", `SELECT count(*) FROM vector_findings f
	                  JOIN vector_scans v ON v.id = f.scan_id
	                  WHERE v.scope_target_id = $1 AND NOT (`+controlURLSQL("f.url")+`)`)
	s.Threats = one("threat_model", `SELECT count(*) FROM threat_model WHERE scope_target_id = $1`)
	// mechanisms_examples, plural. The singular spelling silently reported zero.
	s.Mechanisms = one("mechanisms_examples", `SELECT count(DISTINCT mechanism) FROM mechanisms_examples WHERE scope_target_id = $1`)
	// is_active, not a status string. The status column does not exist on this table.
	s.ActiveCredentials = one("active_session_tokens", `SELECT count(*) FROM session_tokens
	                           WHERE scope_target_id = $1 AND COALESCE(is_active, FALSE)
	                             AND COALESCE(token_role,'credential') = 'credential'`)

	// Both halves of the union are evidence a fragment is in use on this target: a captured URL that
	// carried one, and an endpoint whose identity consolidation recognised as a client route or
	// flagged as having had a fragment. A hash-routed SPA produces the second; an anchor-linked page
	// produces the first.
	s.FragmentsObserved = one("observed_fragments", `
		WITH seen AS (
			SELECT 1 FROM manual_crawl_captures
			 WHERE scope_target_id = $1 AND COALESCE(url,'') LIKE '%#%'`+inScope("capture_host(url)")+`
			UNION ALL
			SELECT 1 FROM consolidated_url_endpoints
			 WHERE scope_target_id = $1 AND deleted_at IS NULL
			   AND (COALESCE(client_route,'') <> ''
			        -- had_fragment is a KEY INSIDE normalization_flags, not a column. Written as a
			        -- column the query errors, one() records the check as unreadable, and the gap is
			        -- then silent for the wrong reason.
			        OR COALESCE((normalization_flags->>'had_fragment')::boolean, FALSE))`+inScope(endpointHost)+`
		)
		SELECT count(*) FROM seen`)

	for _, point := range VectorInsertionPoints {
		s.VectorsByPoint[point] = 0
	}
	rows, err := dbPool.Query(ctx, `
		SELECT insertion_point, count(*) FROM attack_vectors
		WHERE scope_target_id = $1 AND deleted_at IS NULL`+inScope("domain")+` GROUP BY insertion_point`, id)
	if err == nil {
		defer rows.Close()
		for rows.Next() {
			var p string
			var n int
			if rows.Scan(&p, &n) == nil {
				s.VectorsByPoint[p] = n
			}
		}
	}

	domain := WholeDomainOf(scope.primary)
	if hosts, err := dbPool.Query(ctx, `SELECT DISTINCT lower(`+endpointHost+`) FROM consolidated_url_endpoints
		WHERE scope_target_id = $1 AND deleted_at IS NULL ORDER BY 1`, id); err == nil && domain != "" {
		defer hosts.Close()
		for hosts.Next() {
			var host string
			if hosts.Scan(&host) == nil && hostWithinDomain(host, domain) && scope.HostState(host) == hostStateWaiting {
				s.WaitingHosts = append(s.WaitingHosts, host)
			}
		}
	}
	return s
}

// adviseOnState is the whole judgement, kept pure so it is testable without a database.
func adviseOnState(s TargetState) []AdvisorFinding {
	var out []AdvisorFinding
	add := func(sev, step, title, detail, action, pillar string) {
		out = append(out, AdvisorFinding{sev, step, title, detail, action, pillar})
	}

	// THE CHECK THIS FILE EXISTS FOR.
	if s.ContentDiscovery == 0 && s.FuzzRuns == 0 {
		add("blocker", "content-discovery", "Nobody has searched this target for hidden paths yet",
			"There is no fuzz flow for content discovery, and no fuzz flow has ever run. So it is not "+
				"known whether the target has paths that nothing links to.",
			"Create a fuzz flow for content discovery with a step whose request starts with GET /{{p01}}"+" at the root of the web server, and run it. This is the first command on a new target. "+
				"Every later step can only work with the endpoints that it finds.",
			"recon")
	} else if s.ContentDiscovery == 0 && s.FuzzRuns > 0 {
		add("gap", "content-discovery", "Fuzzing has run, but never for paths",
			fmt.Sprintf("This target has %s, but no fuzz flow for content discovery. Fuzzing parameters, "+
				"headers or cookies only tests endpoints that are already known, and never finds a new path.",
				plural(s.FuzzRuns, "fuzz run")),
			"Add a fuzz flow for content discovery. Fuzzing parameters finds hidden input on endpoints "+
				"that you already have, but it cannot find a new endpoint.",
			"recon")
	}

	if s.CrawlCaptures == 0 {
		add("blocker", "manual-crawl", "No traffic of the application was captured yet",
			"The manual crawl has not captured anything. It is the source of attack vectors with a real "+
				"body, real headers or real cookies. Without it the list of attack vectors is short and has "+
				"mostly query parameters.",
			"Browse the application with the capture extension while you are signed in. Submit every "+
				"form, because looking at the page with the form is not enough.",
			"recon")
	}

	if n := len(s.WaitingHosts); n > 0 {
		named := s.WaitingHosts[:min(n, leftOutHostsNamed)]
		more := ""
		if n > len(named) {
			more = fmt.Sprintf(" and %s", plural(n-len(named), "more host"))
		}
		add("gap", "manual-crawl", "Some hosts are waiting for your decision",
			fmt.Sprintf("Endpoints were found on %s%s. No tool sends anything there until you allow it.",
				strings.Join(named, ", "), more),
			"Open the results of Manual crawling and look under Hosts. Allow the hosts that your program "+
				"covers, and exclude the others.",
			"recon")
	}

	if s.Vectors == 0 && (s.CrawlCaptures > 0 || s.Endpoints > 0) {
		add("blocker", "consolidate-vectors", "There is data, but there are no attack vectors",
			fmt.Sprintf("This target has %s and %s, but no attack vectors. Every scanner works with the list of "+
				"attack vectors, so all of them would find nothing.",
				plural(max(s.CrawlCaptures, 0), "captured request"), plural(max(s.Endpoints, 0), "endpoint")),
			"Run Consolidate Attack Vectors.", "injection")
	}

	// Insertion point coverage. An empty point is a guaranteed clean report from every tool.
	if s.Vectors > 0 {
		var empty []string
		fragmentEmpty := false
		for _, p := range VectorInsertionPoints {
			if s.VectorsByPoint[p] != 0 {
				continue
			}
			// THE FRAGMENT IS JUDGED SEPARATELY, AND USUALLY NOT AT ALL.
			//
			// Every other point on this list is discoverable, so a zero means nobody looked. A
			// fragment never reaches the server: no crawler, archive or parameter miner can find
			// one, and an application using history routing rather than hash routing has none to
			// find. Counting it with the others produced a gap on EVERY history-routed target,
			// telling the operator that every tool in every section was blind (only domdig can
			// reach a fragment at all) and advising them to hand-write vectors for client routes
			// that do not exist. A zero that is the truth must not be reported as a hole.
			if p == "fragment" {
				fragmentEmpty = true
				continue
			}
			empty = append(empty, p)
		}
		if len(empty) > 0 {
			add("gap", "consolidate-vectors", "Some insertion points have no attack vector",
				fmt.Sprintf("There is no attack vector for %s. Every tool in every section reports nothing "+
					"there, because nothing was sent. That is a gap and not a clean result.",
					strings.Join(empty, ", ")),
				"Add attack vectors by hand for these insertion points, on endpoints where they make sense. "+
					"Or accept the gap and write down that this target was not tested there.",
				"injection")
		}
		// Raised ONLY on evidence. Greater than zero, so an unreadable check (-1) stays silent too:
		// this advisor's own rule is that an unknown never becomes advice.
		if fragmentEmpty && s.FragmentsObserved > 0 {
			add("gap", "consolidate-vectors", "This target uses fragments, but no attack vector covers them",
				fmt.Sprintf("A fragment (the part of a URL after #) was seen in %s, but there is no attack vector "+
					"for one. DOM XSS often starts in the fragment, and tools that only send requests "+
					"cannot test it, so nothing has tested it yet.",
					plural(s.FragmentsObserved, "URL")),
				"Run Consolidate Attack Vectors, which takes the fragment from the captured traffic and from "+
					"the routes of the application. Then scan these attack vectors with domdig, which opens them "+
					"in a browser.",
				"injection")
		}
	}

	if s.Vectors > 0 && s.VectorScans == 0 {
		add("gap", "vector-scanning", "There are attack vectors, but no scan has run",
			fmt.Sprintf("This target has %s, and none was scanned yet.", plural(s.Vectors, "attack vector")),
			"Choose three to five attack vectors that are worth testing and scan them with the sections "+
				"that fit. Do not run everything at once. Work on a few, then go back to recon.",
			"injection")
	}

	if s.UnverifiedScans > 0 {
		add("blocker", "vector-scanning", "Some scans did not finish, so their results do not count",
			fmt.Sprintf("%d of %s stopped early, failed the test that shows that the tool works, or "+
				"tested nothing. Their results are unverified and not clean.",
				s.UnverifiedScans, plural(s.VectorScans, "scan")),
			"Read the result and \"What ran\" of each of these scans, fix the cause and run them again. "+
				"Until then, do not count them as tested.",
			"injection")
	}

	if s.DeniedEndpoints == 0 {
		sev, detail := "gap", "No endpoint on this target has answered with 401 or 403 yet."
		if s.ContentDiscovery == 0 {
			sev = "blocker"
			detail += " That is expected, because nobody has searched for hidden paths. A path that nobody " +
				"requests cannot refuse anything."
		}
		add(sev, "access-bypass", "The access bypass section has nothing to test",
			detail,
			"Run content discovery first. This section works with the 401 and 403 responses that it "+
				"finds. They are also interesting on their own, because such a page often exists and is only "+
				"hidden from you.",
			"logic")
	}

	if s.CrawlCaptures > 0 && s.ActiveCredentials == 0 {
		add("gap", "authentication", "No active session token",
			"The application was crawled, but no session token is active. A scan would now test the "+
				"application without signing in, and if the application needs a sign-in, the scan only tests "+
				"the sign-in page.",
			"Record a sign-in flow and make sure that a token is active before you scan. The number that "+
				"matters is the active one and not the total.",
			"logic")
	}

	// Logic testing. rs0n's four logic attack vector types all need the application to be understood
	// first, and mechanisms are how this framework records that understanding.
	if s.Mechanisms == 0 && s.CrawlCaptures > 0 {
		add("gap", "threat-model", "No mechanisms are written down, so there is nothing to test the logic with",
			"A logic attack vector is a mechanism that is too complex, a database query with an id from "+
				"the request, fine-grained access control or a hacky implementation. No scanner finds these, "+
				"and you cannot write them down before you have described how the application works.",
			"Write down the mechanisms, the notable objects and the security controls. Then write "+
				"threats for them. Start with spoofing and elevation of privilege, because no tool can help "+
				"with these.",
			"logic")
	} else if s.Threats == 0 && s.Mechanisms > 0 {
		add("gap", "threat-model", "There are mechanisms, but no threats",
			fmt.Sprintf("You wrote down %s, but the threat model is empty.", plural(s.Mechanisms, "mechanism")),
			"Write one threat for each mechanism. Name one endpoint and one concrete test.",
			"logic")
	}

	if len(s.Unreadable) > 0 {
		add("note", "", "Some checks could not be run",
			fmt.Sprintf("The framework could not read this data: %s. The advice above only uses the data that "+
				"it could read.", strings.ReplaceAll(strings.Join(s.Unreadable, ", "), "_", " ")),
			"This is a problem of the framework and not of the target. It is not known whether this work "+
				"was done. Load the advice again, and look at the log of the server if it stays.",
			"")
	}

	if len(out) == 0 {
		// THE FLOOR, NOT THE FINISH. The advisor runs about ten finite checks; satisfying all of them
		// means nothing obviously missing, which is the exact state in which an operator concludes the
		// target is done and stops. It is not done. The checks are a tiny subset of the search space,
		// which is unbounded: another wordlist, path depth, header, parameter, value, encoding, verb,
		// auth state, host or chain always exists. So this is still advice to keep going, phrased as the
		// concrete next moves rather than a congratulation. It stays a NOTE, not a gap, on purpose: it
		// reports no MEASURED hole, and the blocked and gaps counts must stay zero so a caller (and the
		// MCP education layer) can read this floor state from them. The engagement-scope anti-quit push
		// is carried as a separate field, never by inflating these measured counts.
		add("note", "", "All checks are done, but you are not finished",
			"Every step that is checked here has given a result. That is only the start: these ten "+
				"checks cover a small part of what you can test, and they say nothing about the endpoint, "+
				"the parameter or the value that you have not tried yet. A live target is never finished, "+
				"and calling it clean at this point is the most common mistake.",
			"Go back to recon to find more of the attack surface, then choose three to five new attack "+
				"vectors. These always work: run content discovery again, also inside directories and with "+
				"another word list (raft, assetnote or one from the JavaScript of the target). Search every "+
				"endpoint for hidden parameters with a new list. Try header, cookie and path with encodings "+
				"and an out-of-band callback. Send requests again with HEAD, OPTIONS, PUT, PATCH and "+
				"X-HTTP-Method-Override. Read the JavaScript again for routes that load later or sit behind "+
				"a feature flag. Test everything again after the next release of the application.",
			"recon")
	}
	return out
}

func countSeverity(findings []AdvisorFinding, severity string) int {
	n := 0
	for _, f := range findings {
		if f.Severity == severity {
			n++
		}
	}
	return n
}
