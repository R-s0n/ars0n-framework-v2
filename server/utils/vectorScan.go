package utils

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"maps"
	"os/exec"
	"regexp"
	"runtime/debug"
	"slices"
	"strings"
	"time"
)

// Running one tool over the eligible attack vectors, one vector at a time.
//
// PER VECTOR, deliberately, rather than handing the tool a list. Three reasons, all measured:
//
//   - Aim. dalfox needs `-p <name>:<location>` to reach anything but the query string, and sqlmap
//     and ghauri need the * marker on the specific cookie or header. Both come from the vector. A
//     batch run loses that: sqlmap handed a URL list tests each URL's query parameters at level 1
//     and silently never touches a cookie.
//   - Attribution. A finding has to belong to a vector, or the results screen cannot say which of
//     the operator's rows is the vulnerable one.
//   - Progress. The standing complaint about the ffuf card was that a running scan did not say which
//     step it was on. One exec per vector makes "vector 14 of 63" a fact rather than an estimate.
//
// WHAT THIS RUNNER WILL NOT DO: sqlmap's file-write, OS-command, out-of-band shell and registry
// options are absent from its vocabulary, so they cannot be set here. Reading data is exposed,
// because proving impact is the point of the exercise; writing to a target or executing code on it
// is not something to trigger from a checkbox that then sweeps every eligible vector unattended. An
// operator who needs those runs sqlmap directly against the one vector that warrants it.

// vectorSessionCheckEvery is how many vectors run between session liveness probes.
//
// Not every vector: the probe is two requests (the credential arm and the control arm) and a scan
// of sixty vectors would pay a hundred and twenty extra requests for a session that almost never
// dies mid-run. Not once at the start either, which is what every tool already effectively does and
// is exactly what missed it. Every eight is close enough that at most eight vectors are wasted.
const vectorSessionCheckEvery = 8

// StartVectorScan kicks off a scan and returns immediately with its id. The work runs in a goroutine
// because a scan over sixty vectors takes minutes and an HTTP request that waits for it times out at
// the proxy long before it finishes.
func StartVectorScan(ctx context.Context, scopeTargetID, toolKey string) (string, error) {
	tool, ok := VectorToolByKey(toolKey)
	if !ok {
		return "", fmt.Errorf("no scanner called %s", toolKey)
	}

	vectors, err := loadRowsFor(ctx, tool, scopeTargetID)
	if err != nil {
		return "", err
	}
	settings := loadVectorSettings(ctx, scopeTargetID, toolKey)
	sectionSettings := loadVectorSectionSettings(ctx, scopeTargetID, tool.Category)
	// The operator's per-vector selection, applied here so a deselected vector is recorded as
	// skipped-with-a-reason up front rather than quietly never attempted. This is the call site that
	// decides what traffic goes out; the other two only draw cards.
	report := BuildVectorEligibilityFor(tool, vectors, settings,
		loadFoundVectorIDs(ctx, scopeTargetID, findingCategoryFor(tool)),
		sectionSettings,
		LoadVectorDeselections(ctx, scopeTargetID, toolKey))

	scanID, err := createVectorScan(ctx, scopeTargetID, tool, report, settings)
	if err != nil {
		return "", err
	}

	// The skip verdicts are recorded UP FRONT, so a vector this tool cannot reach is visible as
	// skipped-with-a-reason from the moment the scan starts. Written afterwards it would be
	// indistinguishable from a vector that was tested and came back clean, which is the exact
	// confusion this whole feature exists to prevent.
	for _, verdict := range report.Vectors {
		if verdict.Eligible {
			continue
		}
		if err := recordScanTargetIdentity(ctx, scanID,
			identityFor(verdict.VectorID, verdict.IsBypassTarget, verdict.IsGraphQLTarget,
				verdict.IsLeakTarget, verdict.TargetURL), "skipped", verdict.Reason, 0); err != nil {
			log.Printf("[VECTOR] recording skip for vector %s: %v", verdict.VectorID, err)
		}
	}

	// eligible_vectors is the number of SCANS this run will perform, which for a deduplicating tool
	// is the URL count rather than the vector count. The card counts down against it, so it has to be
	// the same number the loop will produce or the progress bar lies.
	if tool.DedupeKey != nil {
		if _, err := dbPool.Exec(ctx, `UPDATE vector_scans SET eligible_vectors = $2 WHERE id = $1`,
			scanID, countVectorScans(tool, vectors, report)); err != nil {
			log.Printf("[VECTOR] setting scan count: %v", err)
		}
	}

	go runVectorScan(scanID, scopeTargetID, tool, vectors, report, settings, sectionSettings)
	return scanID, nil
}

func runVectorScan(scanID, scopeTargetID string, tool VectorTool, vectors []vectorRow,
	report VectorEligibilityReport, settings, sectionSettings map[string]any) {

	// A scan must never be able to kill the API.
	//
	// This runs as a bare `go runVectorScan(...)`, and Go takes the whole process down when a
	// goroutine panics. There was no recover anywhere in the vector path, while five other long
	// runners in this package already have one (endpointConsolidationRun, endpointScanRun,
	// endpointValidation, katanaCompanyUtils, wafProbeUtils).
	//
	// It was not hypothetical. A nil *HostBudget in the new bypass negative control panicked on the
	// first live control of the first real bypass scan, and that would have taken the api process
	// down with it, killing every other running scan and every request in flight. The ordering bug is
	// fixed; this is the guard that means the next one costs one scan instead of the service.
	//
	// The scan is marked failed rather than left running, because a scan row stuck at "running" with
	// no process behind it is the exact fail-open this section keeps producing.
	defer func() {
		if rec := recover(); rec != nil {
			log.Printf("[VECTOR] PANIC in %s scan %s: %v\n%s", tool.Key, scanID, rec, debug.Stack())
			_, _ = dbPool.Exec(context.Background(), `
				UPDATE vector_scans SET status = 'error', completed_at = NOW(),
				    error = $2
				WHERE id = $1 AND status NOT IN ('completed','error')`,
				scanID, fmt.Sprintf("The scan stopped because of an internal error (%v). Vectors "+
					"without a result were not tested. Run it again.", rec))
		}
	}()

	ctx := context.Background()
	eligible := map[string]bool{}
	for _, v := range report.Vectors {
		if v.Eligible {
			eligible[v.VectorID] = true
		}
	}
	targetHeaderWords, targetParamWords := TargetCacheWordlists(vectors)

	// Vectors that would produce the SAME scan are collapsed, and the representative's findings are
	// attributed to every vector behind it. Without this a cache scan runs its several thousand
	// requests once per vector rather than once per URL.
	shared := map[string][]string{}
	var order []vectorRow
	for _, vector := range vectors {
		if !eligible[vector.ID] {
			continue
		}
		key := vector.ID
		if tool.DedupeKey != nil {
			key = tool.DedupeKey(vector.toInput())
		}
		if _, seen := shared[key]; !seen {
			order = append(order, vector)
		}
		shared[key] = append(shared[key], vector.ID)
	}

	// THE POSITIVE CONTROL runs FIRST, before a single request reaches the real target.
	//
	// First because the answer changes what the rest of the run is worth, and an operator watching a
	// three hour scan should learn in the first thirty seconds that it is not going to count. It is
	// also the cheapest possible ordering: a broken tool is discovered before it wastes the afternoon.
	//
	// It is composed, executed, parsed and recorded through exactly the same path as every other
	// vector. That is deliberate and is the only reason this control is worth anything: the defects it
	// exists to catch have lived in the option table, in argv construction, in a settings value and in
	// the API's NULL handling, none of which a liveness check on the binary would have touched.
	recordTargetHTTPNotes(ctx, scanID, scopeTargetID, tool, settings)
	canary := runCanaryControl(ctx, scanID, scopeTargetID, tool, settings, sectionSettings,
		targetHeaderWords, targetParamWords, len(order))

	// THE BUDGET CONTROL. See vectorRateLimit.go for the measurements; the short version is that a
	// 429 body reflects nothing, so a rate limited scan and a clean one are byte identical and 140
	// vectors were recorded clean with no way to tell which.
	//
	// One plain request before each vector and one after it. Two requests against the ~189 a single
	// dalfox vector spends on one parameter is about 1% overhead, which is what makes this affordable
	// per vector rather than once per scan. Before AND after because the case that actually happened
	// is mid-vector: the window was fine at the start, the vector spent the rest of it, and everything
	// after that was answered by the rate limiter.
	//
	// Built the same way every other request issuer in this package is: LoadScanScope so the boundary
	// is enforced inside Do rather than remembered here, HostBudget so the controls are paced like
	// anything else, and the scoped credentials because the measured budget headers are on the
	// AUTHENTICATED API. An anonymous control would have read /version, which returned 200 throughout
	// the window in which /api/v1/accounts was returning 429.
	budgetPace := NewHostBudget()
	budgetRPS, budgetConcurrency := LoadProbeContext(scopeTargetID).EffectiveRate()
	budgetClient := NewScanClient(budgetPace, vectorBudgetTimeout, "", nil).
		WithScope(LoadScanScope(scopeTargetID))
	budgetAuth := LoadScopedAuthContext(scopeTargetID)
	targetHost := scopeTargetHost(scopeTargetID)
	budgetPaced := map[string]bool{}
	budgetUntested := 0
	// Vectors whose host did not answer at all. Counted apart from the rate limited ones because the
	// operator has to do something else about them.
	unreachable, unreachableWhy := 0, ""
	// The WAF differential is an edge/host property, taken at most once per host and reused for every
	// vector on it. See vectorWafDetect.go: a false Probed is not stored, so a host whose first clean
	// vector could not establish the baseline is retried on the next one.
	wafByHost := map[string]WAFClassObservation{}
	wafUntested := 0
	// The MOST CONSERVATIVE rate any observation justified, not the best one. A window that was
	// nearly spent when it was measured is the one whose number is safe to obey.
	advisedRPS, advisedLimit, advisedWindow := 0.0, 0, 0

	budgetControl := func(phase string, vector vectorRow) BudgetObservation {
		host := strings.ToLower(strings.TrimSpace(vector.Domain))
		if host != "" && !budgetPaced[host] {
			budgetPace.Acquire(host, budgetRPS, budgetConcurrency, "vector budget control")
			budgetPaced[host] = true
		}
		obs := ProbeVectorBudget(ctx, budgetClient, budgetAuth, phase,
			vector.toInput().TargetURL(), host)
		RecordBudgetObservation(ctx, scanID, vector.ID, obs)
		if obs.RecommendedRPS > 0 && (advisedRPS == 0 || obs.RecommendedRPS < advisedRPS) {
			advisedRPS = obs.RecommendedRPS
			advisedLimit, advisedWindow = obs.Snapshot.Limit, obs.Snapshot.WindowSeconds
		}
		return obs
	}

	scanStarted := time.Now().UTC().Add(-2 * time.Second)
	completed, found := 0, 0
	// The vectors this run actually SENT, which is not the same as the vectors it was eligible to
	// send. A cancelled or session-lost scan breaks out of this loop with most of `order` untouched,
	// and the out-of-band collector below must not attribute a callback to a vector nothing was ever
	// sent at. Siblings of a deduped vector are added too, since the payloads carrying their token
	// went out under the representative.
	sentVectors := map[string]bool{}
	for _, vector := range order {
		// CANCELLATION, checked between vectors. A cancelled scan is explicitly NOT clean: everything
		// it did not reach is recorded UNTESTED, for the same reason the session check below does it.
		// An operator who stops a scan and later reads "0 findings" would otherwise be looking at a
		// result that was never produced.
		if vectorScanCancelled(ctx, scanID) {
			reason := fmt.Sprintf("Not tested: the scan was canceled after %d of %d vectors.",
				completed, len(order))
			for _, remaining := range order[completed:] {
				if dbErr := recordScanTargetIdentity(ctx, scanID,
					identityFor(remaining.ID, remaining.IsBypassTarget, remaining.IsGraphQLTarget,
						remaining.IsLeakTarget, remaining.scanRowURL()),
					"error", reason, 0); dbErr != nil {
					log.Printf("[VECTOR] recording cancelled vector %s: %v", remaining.ID, dbErr)
				}
			}
			if _, dbErr := dbPool.Exec(ctx, `
				UPDATE vector_scans SET error = COALESCE(NULLIF(error, ''), $2) WHERE id = $1`,
				scanID, reason); dbErr != nil {
				log.Printf("[VECTOR] recording cancellation: %v", dbErr)
			}
			break
		}

		// THE SESSION CHECK. A long scan cannot tell a clean result from a dead session: once the
		// credential stops being honoured every response becomes the same logged-out page, and every
		// vector after that point looks identically uninteresting. sqlmap ran 2h44m and ghauri 3h49m
		// against a target whose session expires in under an hour, and 102 vectors were recorded clean
		// with nothing to separate them from vectors that were genuinely tested.
		//
		// Checked every vectorSessionCheckEvery vectors rather than every vector, because the probe
		// costs two requests and noticing within a handful of vectors is enough. The remaining vectors
		// are left UNTESTED rather than clean, which is the whole point.
		if completed > 0 && completed%vectorSessionCheckEvery == 0 {
			if alive, why := SessionStillHonoured(ctx, scopeTargetID); !alive {
				log.Printf("[VECTOR] %s: session lost after %d vectors: %s", tool.Key, completed, why)
				reason := fmt.Sprintf("Not tested: the session ended after %d of %d vectors (%s). Capture "+
					"the session again and run the scan again.", completed, len(order), why)
				for _, remaining := range order[completed:] {
					if dbErr := recordScanTargetIdentity(ctx, scanID,
						identityFor(remaining.ID, remaining.IsBypassTarget, remaining.IsGraphQLTarget,
							remaining.IsLeakTarget, remaining.scanRowURL()), "error", reason, 0); dbErr != nil {
						log.Printf("[VECTOR] recording untested vector %s: %v", remaining.ID, dbErr)
					}
				}
				if _, dbErr := dbPool.Exec(ctx,
					`UPDATE vector_scans SET error = $2 WHERE id = $1`, scanID, reason); dbErr != nil {
					log.Printf("[VECTOR] recording session loss: %v", dbErr)
				}
				break
			}
		}

		key := vector.ID
		if tool.DedupeKey != nil {
			key = tool.DedupeKey(vector.toInput())
		}
		siblings := shared[key]

		// Scope is read again for every vector, before the control request as well as the tool, so a
		// host the operator denies during a long scan is left alone from that moment.
		scopeNow := LoadScanScope(scopeTargetID)
		budgetClient.WithScope(scopeNow)
		if why := vectorScopeRefusal(scopeNow, vector); why != "" {
			for _, id := range siblings {
				if dbErr := recordScanTargetIdentity(ctx, scanID,
					identityFor(id, vector.IsBypassTarget, vector.IsGraphQLTarget, vector.IsLeakTarget,
						vector.scanRowURL()), "skipped", why, 0); dbErr != nil {
					log.Printf("[VECTOR] recording out of scope vector %s: %v", id, dbErr)
				}
			}
			completed++
			if _, dbErr := dbPool.Exec(ctx, `
				UPDATE vector_scans SET completed_vectors = $2, current_host = $3
				WHERE id = $1`, scanID, completed, vector.Domain); dbErr != nil {
				log.Printf("[VECTOR] updating progress: %v", dbErr)
			}
			continue
		}

		// The control BEFORE the vector. An already closed window is worth waiting out when the target
		// said how long it would be: the measured window is 60 seconds, against a vector that costs
		// minutes, so waiting is cheaper than throwing the vector away. BudgetWait refuses to wait on
		// an unstated or very long reset, and then the vector is recorded untested rather than run
		// into a wall.
		before := budgetControl("before", vector)
		if wait := BudgetWait(before); wait > 0 {
			log.Printf("[VECTOR] %s: %s budget is spent, waiting %s for the window to reset",
				tool.Key, vector.Domain, wait)
			time.Sleep(wait)
			before = budgetControl("before_after_wait", vector)
		}

		// STILL REFUSED AFTER THE WAIT MEANS THE VECTOR IS NOT SENT. The comment above used to claim
		// the vector was "recorded untested rather than run into a wall", and it was recorded
		// untested and then run into the wall anyway, because runVectorOnce was called
		// unconditionally.
		//
		// That is the expensive half of this bug rather than the dishonest half. BudgetWait returns 0
		// for the two commonest refusal shapes, a 429 with no reset hint and a 429 whose window is
		// longer than we will wait, so on a target that had just answered 429 the runner went ahead
		// and spent a full vector on it: about 189 requests for dalfox. The programme this was
		// measured against treats service degradation as grounds for removal, and hammering a host
		// that has just said no is exactly that.
		//
		// The vector is skipped, not failed. It keeps its untested reason, the operator can re-run it
		// when the window has refilled, and the target is left alone in the meantime.
		if before.Verdict == BudgetRefused || before.Verdict == BudgetExhausted {
			log.Printf("[VECTOR] %s: %s is still refusing after the wait, skipping this vector rather "+
				"than spending it into a closed window", tool.Key, vector.Domain)
			skipReason := BudgetUntestedReason(before, before)
			for _, id := range siblings {
				if dbErr := recordScanTargetIdentity(ctx, scanID,
					identityFor(id, vector.IsBypassTarget, vector.IsGraphQLTarget, vector.IsLeakTarget,
						vector.scanRowURL()), "error", skipReason, 0); dbErr != nil {
					log.Printf("[VECTOR] recording skipped vector %s: %v", id, dbErr)
				}
			}
			RecordBudgetObservation(ctx, scanID, vector.ID, before)
			budgetUntested++
			completed++
			if _, dbErr := dbPool.Exec(ctx, `
				UPDATE vector_scans SET completed_vectors = $2, current_host = $3
				WHERE id = $1`, scanID, completed, vector.Domain); dbErr != nil {
				log.Printf("[VECTOR] updating progress: %v", dbErr)
			}
			continue
		}

		hostSettings, typedNote := vectorSettingsFor(tool, settings, targetHost, vector.Domain)
		findings, warnings, err := runVectorOnce(ctx, scanID, scopeTargetID, tool, vector, hostSettings,
			sectionSettings, targetHeaderWords, targetParamWords, 1)

		// A FLAKY detector gets more than one go before its silence is believed. Findings end the
		// retries, so a tool that works pays nothing for this. See AttemptsWhenEmpty: pphack hit 3
		// times in 6 identical runs against a URL it demonstrably detects, so at one run per vector
		// half of everything it could find was being recorded clean.
		for attempt := 2; attempt <= tool.AttemptsWhenEmpty && err == nil && len(findings) == 0; attempt++ {
			findings, warnings, err = runVectorOnce(ctx, scanID, scopeTargetID, tool, vector, hostSettings,
				sectionSettings, targetHeaderWords, targetParamWords, attempt)
			if len(findings) > 0 {
				warnings = append(warnings, fmt.Sprintf("Found on attempt %d of %d. This tool does not "+
					"find the same problem every time.",
					attempt, tool.AttemptsWhenEmpty))
			}
		}
		completed++
		// siblings is this vector's dedupe group, computed above, and it already contains the vector
		// itself. Payloads carrying a sibling's token went out under the representative, so all of them
		// count as sent.
		sentVectors[vector.ID] = true
		for _, sibling := range siblings {
			sentVectors[sibling] = true
		}

		// The control AFTER the vector, taken before the verdict is written because the verdict
		// depends on it.
		after := budgetControl("after", vector)

		if typedNote != "" {
			warnings = append(warnings, typedNote)
		}
		status, reason := "clean", strings.Join(warnings, " ")
		if err != nil {
			status = "error"
			reason = err.Error()
			log.Printf("[VECTOR] %s vector %s: %v", tool.Key, vector.ID, err)
		} else if len(findings) > 0 {
			status = "findings"
		}

		// A RATE LIMITED VECTOR IS UNTESTED, NOT CLEAN, in the same vocabulary the cancellation and
		// session-loss paths above already use. Findings are never demoted: a payload that fired
		// fired, whatever the target was doing to the requests around it. What changes is the zero.
		if untested := BudgetUntestedReason(before, after); untested != "" {
			if after.Verdict == BudgetProbeFailed {
				unreachable++
				unreachableWhy = firstNonEmpty(unreachableWhy, after.unreachableSentence())
			} else {
				budgetUntested++
			}
			if status == "clean" {
				status = "error"
				reason = strings.TrimSpace(untested + " " + reason)
			} else {
				reason = strings.TrimSpace(reason + " " + untested)
			}
		} else if status == "clean" {
			// The other half of the same idea: a zero that survives is made to carry the measurement
			// that justifies it, so a later reader is not asked to take it on trust.
			reason = strings.TrimSpace(reason + " " + BudgetCleanEvidence(before, after))
		}

		// A page that does not exist runs none of the application's code, so a zero from it says
		// nothing about the vector.
		if status == "clean" && payloadNeedsARoute(tool) {
			if untested := routeNotFoundReason(ctx, budgetClient, budgetAuth, vector, before, after); untested != "" {
				status = "error"
				reason = strings.TrimSpace(untested + " " + strings.Join(warnings, " "))
			}
		}

		// A WAF-BLOCKED VECTOR IS UNTESTED, NOT CLEAN. The sibling of the rate-limit demotion above,
		// closing the same fail-open from the 403 side instead of the 429 side: if the host cleanly
		// refuses this tool's payload CLASS (a benign control passed, the same request carrying the
		// payload drew a 403/406) then the payloads never reached the application and a surviving zero
		// is inconclusive. Only a still-clean zero is demoted; findings are never touched, because a
		// payload that fired reached a sink whatever the edge did to the others. The differential is
		// taken at most once per host (see wafByHost), and its benign arm is the "before" control that
		// was already sent, so the whole check costs one extra request per host per run.
		if status == "clean" && len(findings) == 0 {
			host := strings.ToLower(strings.TrimSpace(vector.Domain))
			waf, seen := wafByHost[host]
			if !seen {
				waf = ProbeVectorWAFClass(ctx, budgetClient, budgetAuth, tool.Category,
					vector.toInput().TargetURL(), host, before.Status)
				if waf.Probed {
					wafByHost[host] = waf
				}
			}
			if waf.Blocked {
				status = "error"
				reason = strings.TrimSpace(waf.Reason + " " + reason)
				wafUntested++
			}
		}

		// Every vector behind this scan gets the same verdict, so none of them reads as untested.
		for _, id := range siblings {
			if dbErr := recordScanTargetIdentity(ctx, scanID,
				identityFor(id, vector.IsBypassTarget, vector.IsGraphQLTarget, vector.IsLeakTarget,
					vector.scanRowURL()), status, reason, len(findings)); dbErr != nil {
				log.Printf("[VECTOR] recording vector %s: %v", id, dbErr)
			}
		}
		// The vector goes in with the findings so that a tool which reported no request bytes still
		// leaves something an operator can send: the request is composed from this row's captured
		// bytes, which is where the real cookies and headers are.
		found += storeVectorFindings(ctx, scanID, vector, findings)

		if _, dbErr := dbPool.Exec(ctx, `
			UPDATE vector_scans SET completed_vectors = $2, finding_count = $3, current_host = $4
			WHERE id = $1`, scanID, completed, found, vector.Domain); dbErr != nil {
			log.Printf("[VECTOR] updating progress: %v", dbErr)
		}
	}

	// The out-of-band half. A callback is asynchronous by definition, so this happens after every
	// vector has been sent rather than per vector, and it waits before reading: a target that queues
	// its outbound request has not made it yet when the response comes back.
	// REcollapse, not nuclei: the framework's own probe is what sends payloads carrying a canary, and
	// nuclei runs stock upstream templates that never see the webhook. Reading the results URL after
	// a nuclei run would attribute somebody else's callbacks to it.
	// HALF A WEBHOOK IS THE DANGEROUS CASE. Eligibility keys on the listening URL alone, so a target
	// with only that half runs the whole scan, sends every payload, and then never reads an inbox it
	// has no address for. That is thousands of requests whose entire purpose was the callback, filed
	// as a clean result. Said out loud rather than skipped quietly.
	if tool.Key == "recollapse" && !sectionWebhookConfigured(sectionSettings) &&
		strings.TrimSpace(stringifySetting(sectionSettings["listeningWebhookURL"])) != "" {
		detail := "Callbacks were not checked, because \"URL with the received requests\" is empty. " +
			"Set it in " + webhookSettingPlaces + "."
		if _, dbErr := dbPool.Exec(ctx, `
			UPDATE vector_scans SET error = COALESCE(NULLIF(error, ''), $2) WHERE id = $1`,
			scanID, detail); dbErr != nil {
			log.Printf("[VECTOR] recording missing results URL: %v", dbErr)
		}
	}

	if tool.Key == "recollapse" && sectionWebhookConfigured(sectionSettings) {
		// TWO READS of the results URL, sharing one dedup set.
		//
		// The first, webhookSettleDelay after the last vector, catches the target that fetches the
		// payload while it answers the request. A STORED / second-order SSRF does not show up then: the
		// payload is persisted and a backend job fetches it minutes later, after the first read has
		// already reported. The second read, webhookSecondOrderDelay later, attributes that late callback
		// to the exact vector and parameter whose canary it carries.
		//
		// seen is threaded through both so a canary already filed on the first read is skipped on the
		// second: storeVectorFindings INSERTs unconditionally and the webhook keeps every record, so
		// without a shared set the second read would double-file every first-read hit.
		//
		// This runs before the scan is marked completed, so the row stays "running" for the extra settle.
		// On a scan that already ran for hours that is the right trade for catching a stored SSRF; the
		// alternative, firing late payloads and never reading the inbox they land in, is the silent clean
		// this section exists to avoid. The second read's long wait is skipped on an explicit cancel,
		// since the operator asked the run to stop; the first read still ran, so nothing already called
		// back is lost.
		seen := map[string]bool{}
		found += collectWebhookFindings(ctx, scanID, tool, vectors, sentVectors, sectionSettings,
			webhookSettleDelay, webhookPhaseFirst, seen, scanStarted)
		if !vectorScanCancelled(ctx, scanID) {
			found += collectWebhookFindings(ctx, scanID, tool, vectors, sentVectors, sectionSettings,
				webhookSecondOrderDelay, webhookPhaseSecondOrder, seen, scanStarted)
		}
		if _, err := dbPool.Exec(ctx, `UPDATE vector_scans SET finding_count = $2 WHERE id = $1`,
			scanID, found); err != nil {
			log.Printf("[VECTOR] updating finding count: %v", err)
		}
	}

	// WHAT THE TARGET SAID ABOUT ITS OWN BUDGET, at the scan level.
	//
	// The advice goes in its own column so it survives a run that also failed for another reason: the
	// measured rate is the number to set before the NEXT run, and folding it into error would lose it
	// exactly when something went wrong. The untested count goes into error with COALESCE, alongside
	// cancellation and session loss, because it is the same class of statement: this run does not
	// count for those vectors.
	if advice := BudgetRateAdvice(advisedRPS, advisedLimit, advisedWindow); advice != "" {
		if _, dbErr := dbPool.Exec(ctx, `UPDATE vector_scans
			SET rate_advice = CONCAT_WS(' ', NULLIF(rate_advice, ''), $2::text) WHERE id = $1`,
			scanID, advice); dbErr != nil {
			log.Printf("[VECTOR] recording rate advice: %v", dbErr)
		}
	}
	if unreachable > 0 {
		summary := fmt.Sprintf("Not tested: %d of %d vectors. %s",
			unreachable, len(order), unreachableWhy)
		if _, dbErr := dbPool.Exec(ctx, `
			UPDATE vector_scans SET error = COALESCE(NULLIF(error, ''), $2) WHERE id = $1`,
			scanID, summary); dbErr != nil {
			log.Printf("[VECTOR] recording unreachable target: %v", dbErr)
		}
	}
	if budgetUntested > 0 {
		summary := fmt.Sprintf("Not tested: %d of %d vectors, because the target limited the number "+
			"of requests. Lower the speed of the tool and run the scan again.", budgetUntested, len(order))
		if _, dbErr := dbPool.Exec(ctx, `
			UPDATE vector_scans SET error = COALESCE(NULLIF(error, ''), $2) WHERE id = $1`,
			scanID, summary); dbErr != nil {
			log.Printf("[VECTOR] recording budget exhaustion: %v", dbErr)
		}
	}
	if wafUntested > 0 {
		summary := fmt.Sprintf("Not tested: %d of %d vectors, because a web application firewall "+
			"blocked the payloads before they reached the application.", wafUntested, len(order))
		if _, dbErr := dbPool.Exec(ctx, `
			UPDATE vector_scans SET error = COALESCE(NULLIF(error, ''), $2) WHERE id = $1`,
			scanID, summary); dbErr != nil {
			log.Printf("[VECTOR] recording waf block: %v", dbErr)
		}
	}

	// A FAILED CONTROL WITHHOLDS THE VERDICT. Written last so it cannot be overwritten by the session
	// check, and written with COALESCE so it never clobbers a session-loss message that is already
	// there: both mean the run does not count, and the first one to notice is the one worth reading.
	if canary.Ran && !canary.Passed {
		if _, err := dbPool.Exec(ctx, `
			UPDATE vector_scans SET error = COALESCE(NULLIF(error, ''), $2) WHERE id = $1`,
			scanID, canary.Detail); err != nil {
			log.Printf("[VECTOR] recording failed control for %s: %v", tool.Key, err)
		}
	}

	// Before the status: the page reads the progress again the moment the scan is reported as over.
	RefreshVectorNothingMarks(ctx, scopeTargetID)
	if _, err := SaveScanRow(`
		UPDATE vector_scans SET status = 'completed', completed_at = NOW(), current_host = ''
		WHERE id = $1`, scanID); err != nil {
		log.Printf("[VECTOR] completing scan %s: %v", scanID, err)
	}
	pruneVectorTraces(ctx, scopeTargetID, tool.Key)
}

// pruneVectorTraces ages out stored output for one tool on one target.
//
// Retention itself was never the bug. Keeping every run forever grows without bound: one row per
// vector per run, up to vectorTraceStdoutLimit (64 KB) each, on a table nothing else deletes from.
// The two defects were that the old policy DELETED the row, which made a pruned run and a run that
// never happened indistinguishable, and that it counted SCANS, which under this operator's
// one-vector-per-scan pattern kept 3 vectors out of 140 (measured: every dalfox scan before 21:14
// had 0 traces and every one after had 2).
//
// So: the row always survives, only stdout is replaced, and the unit of retention is the vector run.
// planTraceBlanking holds the policy and is tested without a database; this function is the query
// around it. The verdict rows in vector_scan_vectors and the findings are untouched either way.
func pruneVectorTraces(ctx context.Context, scopeTargetID, toolKey string) {
	rows, err := dbPool.Query(ctx, `
		SELECT t.id::text, t.timed_out, t.exit_detail, t.stdout_pruned
		FROM vector_scan_traces t
		JOIN vector_scans s ON s.id = t.scan_id
		WHERE s.scope_target_id = $1 AND s.tool = $2
		ORDER BY t.created_at DESC, t.id DESC
		LIMIT $3`, scopeTargetID, toolKey, vectorTraceScanRows)
	if err != nil {
		log.Printf("[VECTOR] reading traces to prune for %s: %v", toolKey, err)
		return
	}
	var all []traceRetention
	for rows.Next() {
		var row traceRetention
		if rows.Scan(&row.ID, &row.TimedOut, &row.ExitDetail, &row.Pruned) != nil {
			continue
		}
		all = append(all, row)
	}
	rows.Close()

	blank := planTraceBlanking(all)
	if len(blank) == 0 {
		return
	}
	// stdout_bytes is deliberately NOT reset. It is how big the output WAS, which is half of what a
	// reader wants from a row whose output is gone, and overwriting it with the length of the note
	// would quietly turn a 64 KB run into a 200 byte one.
	if _, err := dbPool.Exec(ctx, `
		UPDATE vector_scan_traces
		SET stdout = $2, stdout_pruned = TRUE, pruned_at = NOW()
		WHERE id::text = ANY($1) AND stdout_pruned = FALSE`,
		blank, vectorTracePrunedNote); err != nil {
		log.Printf("[VECTOR] pruning traces for %s: %v", toolKey, err)
	}
}

// runCanaryControl runs one tool against the oracle and reports whether it worked.
//
// Everything here is the ordinary path: canaryVectorRow produces a vectorRow, runVectorOnce composes
// and executes it, and the result is recorded against the scan like any other target. The findings it
// produces are stored, deliberately, so an operator can SEE the control that passed rather than being
// asked to take the verdict on trust.
func runCanaryControl(ctx context.Context, scanID, scopeTargetID string, tool VectorTool,
	settings, sectionSettings map[string]any, targetHeaderWords, targetParamWords []string,
	targetVectors int) CanaryOutcome {

	spec, defined := vectorCanaryFor(tool.Key)
	if !defined {
		return CanaryOutcome{Ran: false}
	}

	// A tool missing the section setting it declares cannot compose a command line at all, so its
	// composer refuses the control exactly as it refuses every real vector: nil args, run skipped,
	// zero findings, and a "positive control FAILED" verdict blaming the scanner for an empty
	// webhook field. A control that fails for its own reasons is worse than no control, because it
	// trains the operator to ignore the one that matters.
	if tool.RequiresSectionSetting != "" &&
		strings.TrimSpace(stringifySetting(sectionSettings[tool.RequiresSectionSetting])) == "" {
		return CanaryOutcome{Ran: false}
	}

	// "The oracle is down" and "the scanner is broken" produce the same zero and deserve different
	// messages. Claiming a tool is broken when the control target is simply not running is how a
	// safety mechanism loses the operator's trust, after which it may as well not exist.
	if !canaryReachable(ctx) {
		detail := "The self test of " + tool.Name + " did not run, because the test service at " +
			canaryHost() + " did not answer. This scan is unverified. Start the " +
			"service and run the scan again."
		if err := recordScanTargetIdentity(ctx, scanID,
			identityFor("", false, true, false, "http://"+canaryHost()+spec.Path),
			"error", detail, 0); err != nil {
			log.Printf("[VECTOR] recording unreachable control: %v", err)
		}
		return CanaryOutcome{Ran: true, Passed: false, Detail: detail}
	}

	row := canaryVectorRow(scopeTargetID, tool.Key, spec)

	// A RECENT PASS FOR THE SAME TOOL, SETTINGS, CONTAINERS AND ORACLE IS STILL EVIDENCE.
	//
	// The control proves a TOOL AND ITS SETTINGS work; it says nothing about the vector being
	// scanned. Every control failure this project has actually hit is of that kind: ghauri
	// rejecting --delay 0.5, dalfox blinded by --user-agent, Forbidden printing its usage banner,
	// an oracle image serving its index page. None of them varies per vector, so running the
	// control once per vector re-measures a constant.
	//
	// It costs real time. An authenticated campaign is one scan per vector because the session is
	// refreshed between them, and the control is 49.7s for sqlmap and 129s for ghauri. Across a
	// 140-vector arm that is 1.9 hours and 5.0 hours respectively, about a quarter of the run.
	//
	// canaryReusablePass fails closed on every gate: unknown container state, changed settings,
	// restarted or rebuilt container (tool OR oracle), an oracle that stopped serving the marker,
	// age, a use cap, and any recorded failure, which also forces two consecutive fresh passes
	// before reuse resumes. The only error direction available is running the control more often.
	if reused, ok := canaryReusablePass(ctx, tool, spec, canarySettings(tool, settings), sectionSettings); ok {
		if dbErr := recordScanTargetIdentity(ctx, scanID,
			identityFor(row.ID, row.IsBypassTarget, row.IsGraphQLTarget, row.IsLeakTarget, row.EvidenceURL),
			canaryReusedStatus, canaryPassReason(tool.Key, reused), 0); dbErr != nil {
			log.Printf("[VECTOR] recording reused control: %v", dbErr)
		}
		return reused
	}

	findings, _, err := runVectorOnce(ctx, scanID, scopeTargetID, tool, row,
		canarySettings(tool, settings), sectionSettings, targetHeaderWords, targetParamWords, 1)
	outcome := evaluateCanary(spec, true, len(findings), err)

	if outcome.Passed {
		recordCanaryPass(ctx, tool, spec, canarySettings(tool, settings), sectionSettings)
	} else {
		recordCanaryFailure(tool.Key)
	}

	// canaryPassReason, not an inline string, so the recollapse control's coverage caveat (it proves
	// the open-redirect path only) rides the fresh pass exactly as it rides the reused one.
	status, reason := "findings", canaryPassReason(tool.Key, outcome)
	if !outcome.Passed {
		status, reason = "error", canaryFailureMessage(tool.Key, spec, targetVectors)
		log.Printf("[VECTOR] %s FAILED its positive control", tool.Key)
	}
	if dbErr := recordScanTargetIdentity(ctx, scanID,
		identityFor(row.ID, row.IsBypassTarget, row.IsGraphQLTarget, row.IsLeakTarget, row.EvidenceURL),
		status, reason, len(findings)); dbErr != nil {
		log.Printf("[VECTOR] recording control verdict: %v", dbErr)
	}
	storeVectorFindings(ctx, scanID, row, findings)

	if !outcome.Passed {
		outcome.Detail = reason
	}
	return outcome
}

// vectorScanCancelled reports whether an operator has asked this run to stop.
//
// A failed read returns false. Losing a cancellation to a transient database error costs the operator
// a few more vectors; treating a failed read as a cancellation would silently abandon working scans,
// which is much worse. While the database is away the scan waits here, because the vectors it sent
// could not be recorded.
func vectorScanCancelled(ctx context.Context, scanID string) bool {
	var requested bool
	if err := readRunValue(ctx,
		`SELECT COALESCE(cancel_requested, FALSE) FROM vector_scans WHERE id = $1`,
		scanID, &requested); err != nil {
		return false
	}
	return requested
}

// vectorTraceStdoutLimit is the per-run backstop on stored output. It is NOT an evidence policy.
//
// This column is the only copy of what a tool printed. Some of what it prints is the target's own
// bytes: nuclei with -irr writes whole request and response pairs, the sensitive-leak tools print
// recovered file contents, sqlmap prints the rows it dumped. Cutting any of that out is cutting the
// proof out of a finding, so the ceiling is set high enough that no ordinary run reaches it.
//
// It used to be 64 KB, chosen against sqlmap at high verbosity and WCVS on a large wordlist, which
// run to megabytes of progress lines. That reasoning was right about the progress lines and wrong
// about everything else in the buffer: a run whose output is mostly noise is not a reason to throw
// away the runs whose output is the finding. 4 MB holds every measured run in this tree whole and
// still bounds a tool stuck in a print loop.
//
// When it does fire, both ends are kept and the middle is dropped, because the diagnostic content
// (the argument-parser complaint, the usage banner, the "cannot scan offline" refusal, the summary
// line, the crash) sits at one end or the other. stdout_bytes records the FULL length either way
// and stdout_truncated says it happened, so the row never pretends to be complete.
const vectorTraceStdoutLimit = 4 * 1024 * 1024

// recordVectorTrace stores one docker exec: what was run, what came back, how long it took. The output is
// verbatim, the command has its credentials masked.
//
// Failures here are logged and swallowed. A scan must not die because its audit trail could not be
// written, and this table is diagnostic rather than load-bearing.
func recordVectorTrace(ctx context.Context, scanID string, vector vectorRow, tool VectorTool,
	run string, attempt int, command string, output []byte, err error, timedOut bool,
	elapsed time.Duration) {

	full := len(output)
	body := stripANSI(string(output))
	truncated := false
	if len(body) > vectorTraceStdoutLimit {
		// Both ends, because the two things worth reading sit at opposite ones: an argument-parser
		// refusal is printed immediately, and a summary line or a crash is printed last.
		half := vectorTraceStdoutLimit / 2
		body = body[:half] + "\n\n... [" + fmt.Sprintf("%d", len(body)-vectorTraceStdoutLimit) +
			" characters omitted from the middle] ...\n\n" + body[len(body)-half:]
		truncated = true
	}

	// Postgres TEXT cannot hold a NUL byte and rejects the whole insert if one is present. Scanner
	// output is arbitrary bytes, frequently including a target's binary response, so this is not a
	// theoretical concern: without it the trace for exactly the runs worth studying would be the ones
	// that fail to store.
	body = sanitizeForPostgres(body)

	// Apart from the credentials the command is stored as it was executed. This is the field that would have
	// made the ghauri and Forbidden defects a thirty second read rather than an afternoon of reconstruction.
	if _, dbErr := dbPool.Exec(ctx, `
		INSERT INTO vector_scan_traces (scan_id, vector_id, target_url, run_label, attempt,
		    command, stdout, stdout_bytes, stdout_truncated, exit_detail, timed_out, duration_ms)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)`,
		scanID, vector.ID, vector.EvidenceURL, run, attempt,
		sanitizeForPostgres(clipText(command, 8000)), body, full, truncated,
		exitDescription(err), timedOut, elapsed.Milliseconds()); dbErr != nil {
		log.Printf("[VECTOR] recording trace for %s: %v", tool.Key, dbErr)
	}
}

// collectWebhookFindings reads the results URL and turns every token that appears into a finding.
//
// This is what makes a blind SSRF provable. The response half of the scan catches the targets that
// hand the fetched content back; everything else is invisible until the callback arrives, and the
// token is what says WHICH vector made it.
func collectWebhookFindings(ctx context.Context, scanID string, tool VectorTool,
	vectors []vectorRow, sent map[string]bool, sectionSettings map[string]any,
	settle time.Duration, phase string, seen map[string]bool, scanStarted time.Time) int {

	// Keyed per PARAMETER, not per vector. The prober narrows each vector's token once per probeable
	// parameter, so a cookie vector carrying five names produces five distinct canaries and a callback
	// says which of the five called out. Keying on the vector alone would put the finding on the
	// vector and leave the operator to guess among its parameters.
	type callbackOwner struct {
		vectorID string
		param    string
	}
	tokens := map[string]string{}
	owners := map[string]callbackOwner{}
	byID := map[string]vectorRow{}

	for _, vector := range vectors {
		// SENT, not merely eligible. A scan that was cancelled at vector 30 of 67, or that lost its
		// session, never put the last 37 vectors' canaries on the wire, so a hit matching one of them
		// would have to have come from somewhere else: a previous scan of the same target, or another
		// operator's inbox. Filing it here would invent a finding for a vector this run never touched.
		if !sent[vector.ID] {
			continue
		}
		byID[vector.ID] = vector
		base := vectorToken(scanID, vector.ID)

		// The SAME function the prober used, walked in the SAME order, so index N here is index N
		// there. Rebuilding this list any other way is how the collector comes to look for canaries
		// the prober never sent.
		params, _ := ssrfProbeParams(vector.toInput())
		if len(params) == 0 {
			// Refused by the prober, so nothing was ever sent carrying this vector's token. Registering
			// it anyway would let an unrelated hit be attributed to a vector that was never scanned.
			continue
		}
		for index, param := range params {
			// Must match how ProbeSSRFVector built it, EXACTLY: same function, same slice, same order,
			// so index N here is the parameter index N there. A collector looking for a token the
			// prober never sent finds nothing and reports no callback, which is this section's worst
			// failure, a silent clean.
			token := paramToken(base, index)
			tokens[token] = vector.ID
			owners[token] = callbackOwner{vectorID: vector.ID, param: param}
		}
	}
	if len(tokens) == 0 {
		return 0
	}

	select {
	case <-time.After(settle):
	case <-ctx.Done():
		return 0
	}

	hits, err := CheckWebhookResultsSince(ctx, sectionSettings, tokens, scanStarted)
	if err != nil {
		// NOT a silent zero. An unreadable inbox is indistinguishable from an empty one only if
		// nobody says so, and CheckWebhookResults already produces the precise reason: webhook.site
		// answers an unauthenticated read with a 302 to its login page, and a login page contains no
		// tokens. Swallowing that turns "we could not look" into "nothing called out", which is the
		// whole out-of-band half of this section reporting clean without having checked.
		log.Printf("[VECTOR] reading the webhook results (%s): %v", phase, err)
		detail := "The page with the received requests could not be read, so callbacks were not " +
			"checked. Findings from the pages themselves are not affected. " + err.Error()
		if phase == webhookPhaseSecondOrder {
			// The first read already happened, so only the delayed stored-SSRF window is lost here. The
			// in-band and first-read out-of-band findings above are NOT in doubt; say so, rather than
			// letting a failed re-poll read as the whole out-of-band half having gone unchecked.
			detail = "The page with the received requests could not be read a second time, so late " +
				"callbacks were not checked. The other findings are not affected. " + err.Error()
		}
		if _, dbErr := dbPool.Exec(ctx, `
			UPDATE vector_scans SET error = COALESCE(NULLIF(error, ''), $2) WHERE id = $1`,
			scanID, detail); dbErr != nil {
			log.Printf("[VECTOR] recording webhook read failure: %v", dbErr)
		}
		return 0
	}

	stored := 0
	for _, hit := range hits {
		// Already filed on an earlier read. storeVectorFindings does a plain INSERT with no dedup and
		// the webhook keeps every record, so the second-order re-poll re-sees every token the first
		// read did; without this guard each first-read callback would be filed a second time. The
		// canary is unique to one vector/param, so one token is one finding no matter how many reads
		// see it.
		if seen[hit.Token] {
			continue
		}
		vector, ok := byID[hit.Raw]
		if !ok {
			continue
		}
		seen[hit.Token] = true
		owner := owners[hit.Token]

		named := owner.param
		where := "the " + vector.InsertionPoint + " parameter " + named
		if named == "" {
			// A path vector names no parameter: the payload was the segment itself.
			named = strings.Join(vector.Parameters, ",")
			where = "the path segment"
		}

		stored += storeVectorFindings(ctx, scanID, vector, []VectorFinding{{
			VectorID: vector.ID,
			Tool:     tool.Key,
			Kind:     "blind-ssrf",
			Severity: "high",
			Confidence: "confirmed: the target called your webhook with a value that was sent only in " +
				where,
			InsertionPoint: vector.InsertionPoint,
			Param:          named,
			Payload:        hit.Token,
			Method:         vector.Method,
			URL:            vector.EvidenceURL,
			Evidence: "The webhook received a request with " + hit.Token +
				func() string {
					if hit.Detail != "" {
						return " (" + hit.Detail + ")"
					}
					return ""
				}() +
				". This value was sent only in " + where + " of " +
				vector.EvidenceURL + ".",
			DetectionMethod: "out-of-band callback",
		}})
	}
	return stored
}

// runVectorOnce executes one tool against one vector and parses whatever it produced.
// attempt is passed in rather than derived because the retry loop lives in the caller, and the trace
// row is only useful if it can say which of a flaky detector's runs it came from.
func runVectorOnce(ctx context.Context, scanID, scopeTargetID string, tool VectorTool, vector vectorRow,
	settings, sectionSettings map[string]any,
	targetHeaderWords, targetParamWords []string, attempt int) (found []VectorFinding, warned []string, failed error) {

	// Stamped here, on every way out, rather than trusted from each parser. A finding without these
	// looks like one on an ordinary attack vector, its id fails the foreign key and the finding is
	// dropped on its way into the database.
	defer func() {
		for i := range found {
			found[i].IsBypassTarget = vector.IsBypassTarget
			found[i].IsLeakTarget = vector.IsLeakTarget
			found[i].IsGraphQLTarget = vector.IsGraphQLTarget
		}
	}()

	if tool.Compose == nil || tool.Parse == nil {
		return nil, nil, fmt.Errorf("%s cannot be started", tool.Key)
	}

	input := vector.toInput()
	input.Section = sectionSettings
	input.Token = vectorToken(scanID, vector.ID)
	input.ScopeTargetID = scopeTargetID
	if material := cmdiHeldCredentials(scopeTargetID, input.Domain); material != nil {
		input.QueryCredentials = material.QueryParams
	}
	// The address is part of what a tool prints and reports, so everything kept from this run goes
	// through here. The caller stores it.
	defer func() {
		if note := input.defaultsNote(); note != "" {
			warned = append(warned, note)
			for i := range found {
				found[i].Evidence = strings.TrimSpace(found[i].Evidence + "\n" + note)
			}
		}
		hideQueryCredentials(input, found, warned, &failed)
	}()
	if !vector.IsCanary {
		var err error
		if input, settings, _, err = applyVectorTargetHTTP(tool, input, settings); err != nil {
			return nil, nil, fmt.Errorf("UNTESTED: %w", err)
		}
	}
	// SSRFmap escalates to the cloud metadata readers when the finding that unlocked it proved a
	// server-side FETCH rather than only an open redirect. Read per vector here (the composer is kept
	// database-free); a false result -- no fetch signal, an open-redirect-only vector, or an
	// unreadable row -- keeps the safe portscan-only default. Gated to ssrfmap so no other tool pays
	// for the query, and ssrfmap has no canary spec so this never runs for a synthetic control row.
	if tool.Key == "ssrfmap" {
		input.SSRFFetchConfirmed = loadSSRFFetchConfirmed(ctx, scopeTargetID, vector.ID, findingCategoryFor(tool))
	}
	if tool.Key == "jwt-tool" {
		vector.SentTo = strings.TrimSpace(stringifySetting(settings["targetURL"]))
		vector.LooksFor = strings.TrimSpace(stringifySetting(settings["canaryValue"]))
	}
	reportPath := fmt.Sprintf("/tmp/vector-%s-%s.out", scanID[:8], vector.ID[:8])
	defer func() {
		// Clean up container-local tmpfs artifacts (reports, dumped git repos, curl bodies, etc.)
		// so long campaigns never exhaust tmpfs memory inside isolated scanner containers.
		if tool.Container != "" && IsSafeContainerPath(reportPath) {
			cleanCtx, cleanCancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cleanCancel()
			exec.CommandContext(cleanCtx, "docker", "exec", tool.Container,
				"sh", "-c", `rm -rf -- "$1" "$1".*`, "_", reportPath).Run()
		}
	}()
	var scopeArgs []string
	if !vector.IsCanary {
		var err error
		if settings, scopeArgs, err = stayOnHost(ctx, scopeTargetID, tool, input, settings, reportPath+".scope"); err != nil {
			return nil, nil, err
		}
	}
	var warnings []string

	// WCVS discovers unkeyed inputs from a wordlist, and a generic wordlist does not contain this
	// application's own header and parameter names. They are written into its container and appended
	// to its shipped lists, so the scan covers both the infrastructure headers and the ones this
	// target was actually observed using.
	if tool.Key == "wcvs" {
		headerList, paramList := wcvsWordlists(reportPath)
		if err := writeContainerFile(ctx, tool.Container, headerList+".found",
			strings.Join(targetHeaderWords, "\n")+"\n"); err != nil {
			warnings = append(warnings, "The headers found on this target could not be added to the "+
				"word list: "+err.Error())
		}
		if err := writeContainerFile(ctx, tool.Container, paramList+".found",
			strings.Join(targetParamWords, "\n")+"\n"); err != nil {
			warnings = append(warnings, "The parameters found on this target could not be added "+
				"to the word list: "+err.Error())
		}
		// Concatenated inside the container and de-duplicated, keeping first occurrence so WCVS's own
		// ordering survives. Done here rather than in the Dockerfile because the discovered names
		// change with the target.
		const joinScript = `cat -- "$1" "$2" 2>/dev/null | awk 'NF && !seen[$0]++' > "$3"`
		for _, pair := range [][3]string{
			{wcvsShippedHeaderPath, headerList + ".found", headerList},
			{wcvsShippedParamPath, paramList + ".found", paramList},
		} {
			if !IsSafeContainerPath(pair[0]) || !IsSafeContainerPath(pair[1]) || !IsSafeContainerPath(pair[2]) {
				warnings = append(warnings, "The word lists could not be joined.")
				continue
			}
			if err := exec.CommandContext(ctx, "docker", "exec", tool.Container,
				"sh", "-c", joinScript, "_", pair[0], pair[1], pair[2]).Run(); err != nil {
				warnings = append(warnings, "The word lists could not be joined: "+err.Error())
			}
		}
	}

	// Tools that name their own report file are given a DIRECTORY, and it has to exist first: TInjA
	// does not create it and fails with "os.OpenFile: no such file or directory", after which the
	// scan completes having written no report at all. That reads as a clean result.
	if tool.Key == "tinja" || tool.Key == "wcvs" {
		if err := makeContainerDir(ctx, tool.Container, reportPath); err != nil {
			warnings = append(warnings, "The folder for the report could not be created, so results "+
				"can be missing: "+err.Error())
		}
	}

	var tempDir []string
	if tool.StartsBrowser {
		if err := makeContainerDir(ctx, tool.Container, reportPath+".tmp"); err != nil {
			warnings = append(warnings, "The browser can leave files in the container of "+tool.Name+
				", because no folder could be made for them: "+err.Error())
		} else {
			tempDir = []string{"-e", "TMPDIR=" + reportPath + ".tmp"}
		}
	}

	// nuclei is always driven from a RAW REQUEST rather than a URL. Measured: given a URL it fuzzes
	// the query string alone even when the template declares every part; given the request it also
	// fuzzes the body, the headers and the cookies.
	//
	// Nothing else is written beside it any more. It used to be handed a payload file and a template
	// this project wrote; it runs stock upstream templates now, which carry their own payloads.
	if tool.Key == "nuclei-dast" {
		record, err := NucleiBodyRecord(input)
		if err == nil {
			err = writeContainerFile(ctx, tool.Container, reportPath+".in.jsonl", record)
		}
		if err != nil {
			return nil, warnings, fmt.Errorf("writing the request record: %w", err)
		}
	}

	// Upload_Bypass reads a saved request from -r, and that request must carry its *filename*, *data*
	// and *mimetype* markers. An unmarked request is not a weaker scan, it is a false one: the tool
	// re-sends the original bytes unchanged and matches them against the success message, which the
	// original upload satisfies by definition. Composing refuses the same request for the same reason,
	// so a failure here is reported rather than silently producing an empty file.
	if tool.Key == "upload-bypass" {
		marked, err := MarkUploadRequest(input.RawRequestOverride)
		if err != nil {
			warnings = append(warnings, "This request cannot be tested: "+err.Error())
		} else if err := writeContainerFile(ctx, tool.Container, reportPath+".req", marked); err != nil {
			return nil, warnings, fmt.Errorf("writing the request file: %w", err)
		}
	}

	// SSRFmap reads a saved request from -r and refuses to start without it.
	if tool.Key == "ssrfmap" {
		request, _, _ := ssrfmapRequest(input)
		if err := writeContainerFile(ctx, tool.Container, reportPath+".req", request); err != nil {
			return nil, warnings, fmt.Errorf("writing the request file: %w", err)
		}
	}

	// LFIHunt's batch scanner reads a FILE of URLs, so the file has to exist before the command runs.
	// Every parameter the vector names is in that URL with a value, because its checkers enumerate
	// the query string and test what they find: a parameter that is not physically there is one they
	// never see, and the scan reports clean without having touched it.
	if tool.Key == "lfihunt" {
		if err := writeContainerFile(ctx, tool.Container, reportPath+".urls",
			LFIHuntURL(input)+"\n"); err != nil {
			return nil, warnings, fmt.Errorf("writing the URL list: %w", err)
		}
	}

	if tool.Key == "sqlidetector" {
		if err := writeContainerFile(ctx, tool.Container, reportPath+".urls",
			input.TargetURL()+"\n"); err != nil {
			return nil, nil, fmt.Errorf("writing the URL list: %w", err)
		}
	}

	// Runs are the sub-scans one target needs. CacheBoom's -m is required and takes one mode, so
	// deception and poisoning are two invocations; everything else is a single unlabelled run.
	runs := tool.Runs
	if len(runs) == 0 {
		runs = []string{""}
	}

	limit := tool.Timeout
	if limit == 0 {
		// Without a ceiling one endpoint that accepts a connection and never answers holds the whole
		// scan open, and the card sits on "14 of 63" indefinitely with nothing an operator can see.
		limit = 30 * time.Minute
	}

	credentials := LoadScopedAuthContext(scopeTargetID)
	var cookieFlags []string
	for _, key := range []string{"cookie", "cookies", "authCred"} {
		if meta, ok := typedCredentialOption(tool, key); ok && meta.Flag != "" {
			cookieFlags = append(cookieFlags, meta.Flag)
		}
	}
	var all []VectorFinding
	refused := 0
	for _, run := range runs {
		input.Run = run
		path := reportPath
		if run != "" {
			path = reportPath + "." + run
		}

		args, runWarnings := tool.Compose(input, settings, path)
		warnings = append(warnings, runWarnings...)
		if args == nil {
			// The composer refused this run and said why in warnings. When it refuses all of them
			// nothing was sent, and that is not a clean result.
			if refused++; refused == len(runs) {
				return all, nil, fmt.Errorf("Not tested: %s", strings.Join(warnings, " "))
			}
			continue
		}
		if why := unreadableSettingsFile(ctx, tool, settings, args); why != "" {
			return all, warnings, fmt.Errorf("Not tested: %s", why)
		}

		var output []byte
		var err error
		var timedOut bool
		if tool.Key == "wcvs" {
			if args, err = writeWCVSLists(ctx, tool.Container, args, path); err != nil {
				return all, warnings, fmt.Errorf("UNTESTED: %w", err)
			}
		}
		for start := 1; ; start++ {
			// Read again here, because a retry or a second run can be many minutes after the last check.
			if !vector.IsCanary {
				if why := vectorScopeRefusal(LoadScanScope(scopeTargetID), vector); why != "" {
					return all, warnings, fmt.Errorf("Not tested: %s", why)
				}
			}
			runCtx, cancel := context.WithTimeout(ctx, limit)
			// tempDir stays out of execArgs, which is stored so that a person can run it again: by then the
			// folder is gone.
			execArgs := append(vectorExecPrefix(tool, path), args...)
			cmd, stopWatch := vectorToolCommand(runCtx, scanID,
				slices.Concat([]string{"docker", "exec"}, tempDir, scopeArgs, execArgs[1:]))
			startedAt := time.Now()
			output, err = cmd.CombinedOutput()
			elapsed := time.Since(startedAt)
			timedOut = runCtx.Err() == context.DeadlineExceeded
			stopWatch()
			cancel()

			// Written BEFORE any of the branches below, all of which can return. A run that refused its
			// arguments, timed out, or produced nothing is the run whose output is worth reading, so the
			// trace has to survive the early exits rather than being recorded at the happy-path end.
			recordVectorTrace(ctx, scanID, vector, tool, run, attempt,
				"docker "+input.withoutQueryCredentials(credentials.MaskedCommand(execArgs, cookieFlags...)),
				[]byte(input.withoutQueryCredentials(string(output))), err, timedOut, elapsed)

			// A busy machine refuses a new process now and then. That is over in seconds, and one
			// retry costs less than an untested vector.
			if start == 2 || timedOut || !neverStarted(string(output), err) {
				break
			}
			time.Sleep(vectorStartRetryDelay)
		}

		if timedOut {
			// The vector is unfinished, but what the tool proved before the limit is still proved.
			report := ""
			if tool.UsesReportFile {
				report, _ = readContainerFile(ctx, tool.Container, path)
			}
			all = append(all, tool.Parse(string(output), report, vector)...)
			return all, warnings, fmt.Errorf("timed out after %s", limit)
		}

		// REcollapse generates the payloads and the FRAMEWORK sends them. The docker exec above only
		// printed mutations; the requests are made here, in Go, because the framework has to know which
		// payload it put in which parameter for a callback to name anything.
		//
		// This is the one tool whose scan is not the exec. Its exec costs the target nothing at all.
		if tool.Key == "recollapse" {
			// Its OWN deadline. runCtx was cancelled the moment the exec returned, and the ctx in scope
			// here is context.Background (see runVectorScan), so without this the send loop would have
			// no time limit at all and tool.Timeout would silently mean nothing for the one tool whose
			// work is not the exec.
			probeCtx, probeCancel := context.WithTimeout(ctx, limit)
			probed, probeWarnings, probeErr := runREcollapseProbe(probeCtx, input, settings, string(output))
			probeCancel()
			warnings = append(warnings, probeWarnings...)
			all = append(all, probed...)

			// A probe that could not run is an ERROR, so the vector is recorded UNTESTED rather than
			// clean. This branch bypasses every guard the ordinary path applies after it -- the
			// refused-its-command-line check, the produced-nothing check, tool.Incomplete -- so if the
			// failure is not turned into an error here it is turned into a clean result by omission.
			// Findings already proved are returned alongside it: they happened.
			if probeErr != nil {
				return all, warnings, probeErr
			}

			// The exec itself failing means recollapse never printed a usable list, which the probe
			// already reports; this catches the case where it printed something parseable AND failed.
			if err != nil && len(probed) == 0 {
				return all, warnings, fmt.Errorf("REcollapse stopped with an error (%v), so this "+
					"vector was not tested: %s", err, tailOf(string(output)))
			}
			continue
		}

		report := ""
		if tool.UsesReportFile {
			// A scan that found nothing writes no report, which is not an error.
			report, _ = readContainerFile(ctx, tool.Container, path)
			if report == "" && err != nil && !timedOut {
				return all, warnings, fmt.Errorf("%v: %s", err, tailOf(string(output)))
			}
		}
		// A tool that REFUSED ITS OWN COMMAND LINE never sent a request, and must never be filed as
		// clean. The exit code used to be consulted only inside the UsesReportFile branch above, so
		// every tool that reports on stdout had its exit code discarded completely: ghauri exited 2
		// with "argument --delay: invalid int value: '0.5'" and all fifty three vectors were recorded
		// clean in forty seconds, which reads exactly like "there is no SQL injection here".
		//
		// THE EXIT CODE IS NOT THE SIGNAL. A tool can refuse its arguments and still exit ZERO:
		// Forbidden answers a malformed argv with
		//
		//	Missing a mandatory option (-u, -t) and/or optional (-ip, -ir, -v, ...)
		//	Use -h or --help for more info
		//
		// on stdout, exit 0, having written no report. Exit 0 plus no report file is indistinguishable
		// from a clean scan, and that is how ginandjuice.shop was reported to have no 403 bypass on
		// /admin twice, while GET /about with "X-Original-URL: /admin" was returning the admin panel
		// to an anonymous caller.
		//
		// So the MESSAGE decides, and the exit code only widens it. The pairing with "produced
		// nothing" is what stops this firing on a scan that merely quotes such a phrase back out of a
		// target's response: a run that produced a report or a finding plainly ran.
		//
		// Still only a refusal is promoted, never any non-zero exit, because several of these tools
		// exit non-zero as their ordinary way of saying they found nothing, and an operator who
		// learns to ignore errors is back where they started.
		producedNothing := err != nil || (tool.UsesReportFile && strings.TrimSpace(report) == "")
		if !timedOut && producedNothing && refusedItsCommandLine(string(output)) {
			return all, warnings, fmt.Errorf("%s did not accept its settings (%s), so nothing "+
				"was tested: %s", tool.Name, exitInWords(err), tailOf(string(output)))
		}

		// The process that should have run the tool never did, twice.
		if !timedOut && neverStarted(string(output), err) {
			return all, warnings, fmt.Errorf("%s could not be started (%s), so this vector was not "+
				"tested. Run it again: %s", tool.Name, exitInWords(err), tailOf(string(output)))
		}

		// A tool that says its own run was INCOMPLETE is not a clean result. Checked before parsing so
		// that an abort cannot be mistaken for "nothing here", and the findings gathered before the
		// abort are still returned alongside the error. It comes before the check for a crash, because a
		// tool that said why it stopped is clearer than the end of a stack trace.
		if tool.Incomplete != nil {
			if why := tool.Incomplete(string(output), report); why != "" {
				// Appended rather than replaced. A tool that stopped has said why in its own words,
				// which is the better message, but "lower the rate and re-run" is a different
				// instruction from "this tool aborted" and the operator needs it when both are true.
				if rl := throttledByTarget(stripANSI(string(output))); rl != "" {
					why += " The target also limited the number of requests: " + rl
				}
				all = append(all, tool.Parse(string(output), report, vector)...)
				return all, warnings, fmt.Errorf("%s stopped early, so this vector was not fully "+
					"tested: %s", tool.Name, why)
			}
		}

		// A tool that DIED is not a clean result either, and it is the same defect one layer down: the
		// refusal check above only knows argument parser complaints, so a process that started, ran,
		// and then had its runtime kill it walked straight past it into "clean". Measured 2026-09-17:
		// two domdig vectors crashed on a cross origin Stripe iframe in 3.2s and 3.5s with byte
		// identical output and both were filed clean, while the positive control ran 70 seconds.
		//
		// Paired with a NON-ZERO EXIT rather than with producedNothing, and that is deliberate in both
		// directions. Every runtime here dies non-zero (node 1, python 1, go 2, rust 101), so the
		// pairing costs no real crash; and requiring it is what stops a scanner that exited 0 having
		// quoted a target's own stack trace out of a 500 page from being turned into an error. The
		// findings printed before the crash are parsed and returned alongside the error, because a
		// tool that crashed at second 565 had already done most of its work.
		//
		// A signal is the same thing without a stack trace: the kernel ran out of memory, or the scan
		// was cancelled while the tool was working.
		if !timedOut && err != nil && (crashed(string(output)) || killed(err)) {
			all = append(all, tool.Parse(string(output), report, vector)...)
			how := "crashed"
			if !crashed(string(output)) {
				how = "was stopped before it finished"
			}
			return all, warnings, fmt.Errorf("%s %s (%s), so this vector was not fully tested: %s",
				tool.Name, how, exitInWords(err), tailOf(string(output)))
		}

		if tool.Inconclusive != nil {
			if why := tool.Inconclusive(string(output), vector); why != "" {
				all = append(all, tool.Parse(string(output), report, vector)...)
				return all, warnings, fmt.Errorf("Not tested: %s", why)
			}
		}

		// A tool that was RATE LIMITED BY THE TARGET did not test this vector either, and this check
		// is SHARED across every tool rather than per registry entry: see vectorThrottleDetect.go for
		// why, and for the corpus the rule was validated against. It runs after tool.Incomplete
		// because the tool's own account of stopping is the more specific one, and it matters most in
		// the case where tool.Incomplete says nothing at all: the tool did not stop, it exited 0, and
		// it spent the back half of its budget injecting into the rate limiter.
		// stripANSI FIRST, because that is the text the rule was validated against. Every stored
		// trace is stripped on the way into vector_scan_traces, so the 575-trace false positive
		// measurement behind this rule describes stripped output; running the rule on the raw bytes
		// here would be running a different rule from the one that was measured. Cheap, and the
		// runner already pays for one strip per run when it stores the trace.
		if why := throttledByTarget(stripANSI(string(output))); why != "" {
			all = append(all, tool.Parse(string(output), report, vector)...)
			return all, warnings, fmt.Errorf("The target limited the requests of %s, so this vector was "+
				"not fully tested: %s", tool.Name, why)
		}

		parsed := tool.Parse(string(output), report, vector)

		// A tool that said NOTHING AT ALL and has no report file has not demonstrated a clean
		// result. See saidNothingAtAll: this is the last hole in the chain of guards above.
		//
		// timedOut is excluded for the same reason the guards above exclude it: a run stopped at
		// its limit already says so in a warning, and for CacheBoom that is its normal ending.
		if !timedOut && saidNothingAtAll(tool, string(output), len(parsed)) {
			return all, warnings, fmt.Errorf("%s returned nothing (%s), so this vector was not "+
				"tested", tool.Name, exitInWords(err))
		}

		all = append(all, parsed...)
	}
	return all, warnings, nil
}

// countVectorScans reports how many invocations a run will actually make, which for a deduplicating
// tool is the number of distinct targets rather than the number of vectors.
func countVectorScans(tool VectorTool, vectors []vectorRow, report VectorEligibilityReport) int {
	eligible := map[string]bool{}
	for _, v := range report.Vectors {
		if v.Eligible {
			eligible[v.VectorID] = true
		}
	}
	seen := map[string]bool{}
	for _, vector := range vectors {
		if !eligible[vector.ID] {
			continue
		}
		key := vector.ID
		if tool.DedupeKey != nil {
			key = tool.DedupeKey(vector.toInput())
		}
		seen[key] = true
	}
	return len(seen)
}

// readContainerFile reads a report back out of a tool container.
func readContainerFile(ctx context.Context, container, path string) (string, error) {
	// Some tools name the report file themselves. WCVS takes a directory (-gp) and writes
	// WCVS_<timestamp>_<random>_Report.json; TInjA takes a prefix (--reportpath) and writes
	// <timestamp>_Report.jsonl. So the exact path is not knowable in advance and a glob is needed.
	//
	// The glob is *.json*, not *.json: TInjA's extension is jsonl, and a glob that misses it reads
	// nothing, which the runner cannot tell apart from a scan that found nothing. That cost a live
	// run reporting zero findings on a target where the tool had just found five by hand.
	if !IsSafeContainerPath(path) {
		return "", fmt.Errorf("unsafe container report path: %q", path)
	}
	const readScript = `cat -- "$1" 2>/dev/null || cat -- "$1"/*.json* 2>/dev/null`
	out, err := exec.CommandContext(ctx, "docker", "exec", container,
		"sh", "-c", readScript, "_", path).Output()
	if err != nil {
		return "", err
	}
	if strings.TrimSpace(string(out)) == "" {
		return "", fmt.Errorf("empty report")
	}
	return string(out), nil
}

// unreadableSettingsFile names a file from the settings that the tool cannot read. Most tools carry on
// without their word list or payloads, send nothing, and look as if the target were clean.
func unreadableSettingsFile(ctx context.Context, tool VectorTool, settings map[string]any, args []string) string {
	labels := map[string]string{}
	var paths []string
	command := strings.Join(args, "\n")
	for _, key := range slices.Sorted(maps.Keys(tool.Options)) {
		meta := tool.Options[key]
		if meta.Kind != "path" || meta.OwnFile {
			continue
		}
		for _, path := range settingValues(settings[key]) {
			if path = strings.TrimSpace(path); path != "" && strings.Contains(command, path) {
				labels[path] = meta.Label
				paths = append(paths, path)
			}
		}
	}
	if len(paths) == 0 {
		return ""
	}
	for _, path := range missingToolFiles(ctx, tool.Container, paths) {
		if label := labels[path]; label != "" {
			return fmt.Sprintf("%s cannot read %s, the file in \"%s\", or the file is empty. %s", tool.Name, path,
				label, wordlistFolderHelp)
		}
	}
	return ""
}

// missingToolFiles returns the paths that are not a readable file with something in it, or a folder, in
// the container. It is a variable so that a test can answer for the container.
var missingToolFiles = func(ctx context.Context, container string, paths []string) []string {
	const script = `for f; do [ -r "$f" ] && { [ -d "$f" ] || [ -s "$f" ]; } || printf '%s\n' "$f"; done`
	out, err := exec.CommandContext(ctx, "docker", append([]string{"exec", container,
		"sh", "-c", script, "_"}, paths...)...).Output()
	if err != nil {
		return nil // The tool itself then says what is wrong with its container.
	}
	return strings.Split(strings.TrimSpace(string(out)), "\n")
}

// makeContainerDir makes a folder inside a tool container. It is a variable so that a test can run
// without docker.
var makeContainerDir = func(ctx context.Context, container, path string) error {
	return exec.CommandContext(ctx, "docker", "exec", container, "mkdir", "-p", path).Run()
}

// writeContainerFile puts a file inside a tool container, for the tools that read their input from
// one. Written through a constant positional-arg shell redirection rather than `docker cp` so no
// temporary file is needed on the API container's own disk and path can never inject into sh.
func writeContainerFile(ctx context.Context, container, path, content string) error {
	if !IsSafeContainerPath(path) {
		return fmt.Errorf("unsafe container path: %q", path)
	}
	const writeScript = `cat > "$1"`
	cmd := exec.CommandContext(ctx, "docker", "exec", "-i", container,
		"sh", "-c", writeScript, "_", path)
	cmd.Stdin = strings.NewReader(content)
	return cmd.Run()
}

// vectorFindingRequestLimit caps the composed request bytes stored on a finding.
//
// A vector's captured request can carry a multi-megabyte upload body, and a scan that finds fifty
// things would store fifty copies of it. 32 KB holds every ordinary request whole, and the vector
// itself still has the full bytes for anyone who needs them.
const vectorFindingRequestLimit = 32 * 1024

// withFindingEvidence gives a finding request bytes when its tool reported none.
//
// This is the fix for the dominant complaint about the last campaign: 33 of 42 findings carried no
// request and no response, so nobody could tell a real one from a false positive, reproduce it, or
// write it up. Only six of the parsers record an exchange, and the rest are not going to grow one,
// but the framework already knows the vector it aimed and the payload the tool reported, and that is
// enough to render the request the scan was asked to send.
//
// It NEVER overwrites bytes a tool reported. A capture is the better evidence and the whole point of
// this is to keep the two apart: the composed request goes in behind a banner saying it was composed.
func withFindingEvidence(f VectorFinding, vector vectorRow) VectorFinding {
	if strings.TrimSpace(f.RawRequest) != "" {
		return f
	}
	raw, note := ComposeFindingRequest(FindingForRepro{
		Tool:              f.Tool,
		Kind:              f.Kind,
		Method:            firstNonEmpty(f.Method, vector.Method),
		InsertionPoint:    firstNonEmpty(f.InsertionPoint, vector.InsertionPoint),
		Param:             f.Param,
		Payload:           f.Payload,
		URL:               firstNonEmpty(f.URL, vector.EvidenceURL),
		Evidence:          f.Evidence,
		VectorRawRequest:  vector.RawRequest,
		VectorEvidenceURL: vector.EvidenceURL,
	})
	if strings.TrimSpace(raw) == "" {
		// Nothing to compose from: no captured request, no URL on the finding and none on the vector.
		// Left empty rather than filled with something invented, and the API reports the origin as
		// none so the gap is visible instead of being papered over.
		return f
	}
	f.RawRequest = MarkReconstructedRequest(f.Tool, note, clipText(raw, vectorFindingRequestLimit))
	return f
}

func storeVectorFindings(ctx context.Context, scanID string, vector vectorRow,
	findings []VectorFinding) int {

	stored := 0
	for _, f := range findings {
		f = withFindingEvidence(f, vector)
		vectorID, bypassID := vectorFindingIdentity(f)
		if _, err := SaveScanRow(`
			INSERT INTO vector_findings (scan_id, vector_id, bypass_target_id, leak_target_id, tool,
			    kind, severity, confidence, insertion_point, param, payload, method, url, evidence,
			    detection_method, inject_type, raw_request, raw_response, created_at)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,NOW())`,
			scanID, vectorID, bypassID, vectorFindingLeakID(f), f.Tool, f.Kind, f.Severity, f.Confidence, f.InsertionPoint,
			f.Param, f.Payload, f.Method, f.URL, sanitizeForTextColumn(f.Evidence),
			f.DetectionMethod, f.InjectType,
			sanitizeForTextColumn(f.RawRequest), sanitizeForTextColumn(f.RawResponse)); err != nil {
			// Logged rather than swallowed. The ffuf evidence bug was exactly this: raw wire bytes
			// rejected by Postgres, the error discarded, and the UI reporting "no bytes captured".
			log.Printf("[VECTOR] storing finding for vector %s: %v", f.VectorID, err)
			continue
		}
		stored++
	}
	return stored
}

// vectorANSI matches the colour escapes these tools write. ghauri and xssFuzz both print results
// through a colour library, and the codes sit in the middle of the words the parsers match on.
var vectorANSI = regexp.MustCompile(`\x1b\[[0-9;]*[a-zA-Z]`)

// vectorExecPrefix is what comes before the arguments of a tool. Ghauri keeps a session per host in the
// home folder and every run deletes it first, so two runs on one host would delete each other's.
func vectorExecPrefix(tool VectorTool, reportPath string) []string {
	if tool.Key == "ghauri" {
		return []string{"exec", "-e", "HOME=" + reportPath + ".home", tool.Container, tool.Binary}
	}
	return []string{"exec", tool.Container, tool.Binary}
}

func stripANSI(s string) string { return vectorANSI.ReplaceAllString(s, "") }

func mustJSON(v any) []byte {
	out, err := json.Marshal(v)
	if err != nil {
		return []byte("{}")
	}
	return out
}

func tailOf(s string) string {
	s = strings.TrimSpace(s)
	if len(s) > 400 {
		return "..." + s[len(s)-400:]
	}
	return s
}

func betweenWords(line, prefix, suffix string) string {
	_, rest, found := strings.Cut(line, prefix)
	if !found {
		return ""
	}
	value, _, found := strings.Cut(rest, suffix)
	if !found {
		return strings.TrimSpace(rest)
	}
	return strings.TrimSpace(value)
}

// exitDescription renders an exec error for the operator. The success text has to keep starting with
// "0 (success": trace retention and the client both read it.
func exitDescription(err error) string {
	if err == nil {
		return "0 (success)"
	}
	return err.Error()
}

// exitInWords is the exit for a message, where exitDescription is the value stored with a trace.
func exitInWords(err error) string {
	if err == nil {
		return "exit status 0"
	}
	return err.Error()
}

// vectorToolCommand builds the command that runs a tool. A variable so a test can run a scan without
// docker.
var vectorToolCommand = NewTaggedDockerCommand

// vectorStartRetryDelay is how long to wait before starting a tool a second time.
var vectorStartRetryDelay = 3 * time.Second

// neverStarted reports a run in which the tool itself did not run: the docker client could not be
// started, could not reach the daemon, or the daemon could not create the process.
func neverStarted(output string, err error) bool {
	if err == nil {
		return false
	}
	var exit *exec.ExitError
	if !errors.As(err, &exit) {
		return true // the docker client was never executed, so there is no exit status at all
	}
	for _, marker := range []string{
		"runtime/cgo: pthread_create failed",
		"Error response from daemon:",
		"Cannot connect to the Docker daemon",
		"error during connect:",
		"OCI runtime exec failed",
	} {
		if strings.Contains(output, marker) {
			return true
		}
	}
	return strings.Contains(output, "fork/exec") &&
		strings.Contains(strings.ToLower(output), "resource temporarily unavailable")
}

// killed reports a process that a signal ended: aborted, out of memory, segmentation fault or
// terminated. A shell reports those as 128 plus the signal number, and Go as -1 for its own child.
func killed(err error) bool {
	var exit *exec.ExitError
	if !errors.As(err, &exit) {
		return false
	}
	switch exit.ExitCode() {
	case -1, 134, 137, 139, 143:
		return true
	}
	return false
}

// refusedItsCommandLine reports whether output is a command line tool complaining about its own
// arguments rather than reporting the result of a scan.
//
// The markers are the ones argparse, optparse, Go's flag package, cobra and clap print between them,
// which covers every tool this framework drives. Matching on the message rather than on the exit
// code is deliberate: exit 2 means "bad usage" to argparse and "found something" to other tools, so
// the code alone cannot tell the two apart, and the caller pairs this with a non-zero exit anyway.
func refusedItsCommandLine(output string) bool {
	lower := strings.ToLower(output)
	for _, marker := range []string{
		"error: argument",               // argparse, rejecting a value
		"unrecognized arguments",        // argparse, rejecting a flag
		"invalid int value",             // argparse
		"invalid float value",           // argparse
		"invalid choice",                // argparse
		"no such option",                // optparse
		"flag provided but not defined", // go flag
		"flag needs an argument",        // go flag
		"unknown flag",                  // cobra, clap
		"unexpected argument",           // clap
		"unknown option",                // getopt, commander
		// Hand-rolled validators, which are the ones that exit 0. Forbidden prints exactly this and
		// returns success, so nothing about the process says it refused except these words.
		"missing a mandatory option",
		"mandatory option",
		"use -h or --help",
	} {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}

// crashMarkers are the strings a LANGUAGE RUNTIME writes as the process dies. They are matched
// case sensitively and anchored where the runtime anchors them, because the only thing standing
// between this and a wall of false errors is that no scanner writes these about a target.
//
// Not "Exception in thread": grep over docker/*/Dockerfile finds no openjdk, temurin or maven
// image anywhere in this framework, so there is no tool that could emit it and the marker is
// unjustifiable here. Not "Segmentation fault" either, for the same reason: nothing measured.
var (
	// Node's fatal trailer. node prints "Node.js v20.20.2" as the last line of its uncaught
	// exception report and at NO other time, so the line anchor is what makes it safe: a scanner
	// quoting a version string out of a target's page prints it mid-line, not as the whole line.
	// This is the load-bearing Node marker. Measured: 29 of the 30 crashed traces carry it, and
	// only 8 of those also carry triggerUncaughtException, so matching the internal frame alone
	// would have missed 21 crashed runs.
	nodeFatalBanner = regexp.MustCompile(`(?m)^Node\.js v[0-9]`)

	// Go's runtime dump. "panic:" alone is not enough, because nuclei and dalfox print a matched
	// response body and a target is free to say the word: the goroutine dump is what only the Go
	// runtime writes. "fatal error:" covers the runtime aborts that are not panics, such as
	// concurrent map writes, which print the same dump. Go tools here: nuclei, dalfox, wcvs,
	// nomore403, pphack, http2smugl.
	goRuntimeDump = regexp.MustCompile(`goroutine \d+ \[`)
)

// crashed reports whether output is a language runtime announcing that the process DIED, rather
// than a tool reporting the result of a scan.
//
// Measured 2026-09-17: domdig loaded a page carrying a Stripe iframe, reached into the cross origin
// frame, and node killed the process on the unhandled rejection 3.2 seconds in:
//
//	node:internal/process/promises:391
//	    triggerUncaughtException(err, true /* fromPromise */);
//	DOMException: SecurityError: Failed to read a named property 'document' from 'Window' ...
//	Node.js v20.20.2
//
// Both vectors were recorded CLEAN. refusedItsCommandLine could not see it, because a runtime crash
// carries none of the argument parser phrasings, and THE EXIT CODE CANNOT DISCRIMINATE: domdig
// exits 1 both when it found nothing and when it died. The stack trace in stdout is the only
// reliable discriminator, which is why this matches on the message exactly as its companion does.
//
// The design constraint is the same one stated above refusedItsCommandLine and it is the whole
// point: several of these tools exit non-zero as their ordinary way of saying nothing was found, so
// a marker that can appear in a healthy run trades one silent clean for a wall of false errors, and
// an operator who learns to ignore errors is back where they started. Every marker below was
// verified against all 567 rows of vector_scan_traces (2026-09-06 to 2026-09-17): 30 rows match, all
// 30 carry a stack trace, and NONE of the 484 successful exit-0 runs match. That query is the test
// that matters; the unit tests beside it only pin the captured fixtures.
// saidNothingAtAll reports a run that produced NO OUTPUT, NO REPORT FILE and NO FINDINGS, which
// is not a clean result and was being filed as one.
//
// Every other guard in this runner is a TEXT MATCH over the tool's output, and on an empty
// string they all say no: crashed("") is false, refusedItsCommandLine("") is false,
// throttledByTarget("") is empty, and domdigIncomplete("", "") is empty. For a tool registered
// WITHOUT UsesReportFile there is no report to fall back on either, so producedNothing collapses
// to err != nil with nothing to pair it with, and the run reaches the end of runVectorOnce with
// zero findings and no error: a clean vector. A container that was OOM killed or SIGKILLed
// produces exactly this shape. CombinedOutput captures stdout AND stderr, so zero bytes across
// both means the process never got far enough to say anything, whatever its exit code was.
//
// Fourteen of the thirty one registered tools report on stdout alone and are covered here:
// cacheboom, commix, sstimap, graphql-cop, graphw00f, snallygaster, mantra, lfimap, jwt-tool,
// pphack, ssrfmap, ghauri, domdig and xssfuzz. recollapse is the fifteenth and never reaches
// this point, because its branch returns its own error when its probe could not run.
//
// ZERO BYTES is the whole test, deliberately, because the cost of widening it is turning a quiet
// tool into a permanent error. No tool in the registry is silent on a clean run: snallygaster is
// composed with -j and prints an empty array, domdig's -q leaves its -J report line alone, and
// mantra's -s is framework owned precisely because silent mode suppresses the finding lines. A
// tool that really did print nothing when it found nothing would need its own registry flag
// rather than a weaker rule here, and TestSaidNothingAtAllCoversEveryStdoutOnlyTool is where the
// next one would be declared.
func saidNothingAtAll(tool VectorTool, output string, findings int) bool {
	return findings == 0 && !tool.UsesReportFile && strings.TrimSpace(output) == ""
}

func crashed(output string) bool {
	for _, marker := range []string{
		// node's own fatal frame, printed by internal/process/promises when a rejection escapes.
		// This is the exact frame the domdig Stripe crash printed.
		"triggerUncaughtException",
		// The error name node gives a rejection whose reason is not an Error. Same fatal path, other
		// half of it. Zero occurrences in the stored corpus, kept because domdig is puppeteer driven
		// and the rejections it does not catch are the whole failure mode here.
		"UnhandledPromiseRejection",
		// Python's default excepthook header, with the colon, which is how it is always printed.
		// Measured: lfihunt died on a prompt_toolkit EOFError 50 seconds into a run and the vector
		// was recorded clean. Python tools here: sqlmap, ghauri, sqlidetector, commix, sstimap,
		// xssfuzz, lfihunt, lfimap, cacheboom, ssrfmap, graphql-cop, clairvoyance, jwt-tool,
		// snallygaster, recollapse.
		"Traceback (most recent call last):",
		// Rust's panic line: "thread 'main' panicked at src/main.rs:10:5". smugglex is the Rust tool
		// in this set and is built from git HEAD, so it is the one most likely to panic.
		"panicked at",
		// Go aborting before it could start a thread. It prints no goroutine dump, so the check for
		// one below does not see it.
		"runtime/cgo: pthread_create failed",
		"SIGABRT: abort",
	} {
		if strings.Contains(output, marker) {
			return true
		}
	}
	if nodeFatalBanner.MatchString(output) {
		return true
	}
	// Both halves required. See goRuntimeDump.
	if goRuntimeDump.MatchString(output) &&
		(strings.Contains(output, "panic: ") || strings.Contains(output, "fatal error: ")) {
		return true
	}
	return false
}
