package utils

import (
	"encoding/json"
	"strings"
)

// Turning one attack vector plus the stored settings into one sqlmap, ghauri or SQLiDetector command.
//
// Separate from the runner so the rules can be tested without a container, because every one of them
// fails OPEN: a tool given the wrong flag does not error, it exits 0 having tested nothing, and the
// operator reads a clean result for a vector that was never touched.
//
// THE RULE, measured on both sqlmap and ghauri by changing one flag at a time against a target whose
// five insertion points all reach the same unsanitised query:
//
//	cookie, level 1, --cookie "sid=1"          NOT TESTED (exit 0, no finding)
//	cookie, level 2, --cookie "sid=1"          Parameter: sid (COOKIE)
//	cookie, level 1, --cookie "sid=1*"         Parameter: sid (COOKIE)
//	header, level 1, -H "X-Account-Id: 1"      NOT TESTED
//	header, level 3, -H "X-Account-Id: 1"      NOT TESTED  <- level 3 is User-Agent/Referer/Host only
//	header, level 1, -H "X-Account-Id: 1*"     Parameter: X-Account-Id (HEADER)
//	path,            -u ".../path/1*"          Parameter: #1* (URI)
//
// So the composer MARKS ITS TARGET and never relies on --level. Raising the level is left to the
// operator as a way to widen the search, not as the thing that makes their vector get tested.

// ComposeSqlmap builds the sqlmap argv for one vector.
func ComposeSqlmap(v VectorInput, settings map[string]any, reportPath string) ([]string, []string) {
	tool, _ := VectorToolByKey("sqlmap")
	var warnings []string

	args := []string{"/opt/sqlmap/sqlmap.py", "-u", sqliTargetURL(v)}

	method := strings.ToUpper(strings.TrimSpace(v.Method))
	if method != "" && method != "GET" {
		args = append(args, "--method", method)
	}
	if body := vectorRequestBody(v); body != "" {
		args = append(args, "--data", body)
	}

	// -p names the parameter to test, which stops sqlmap wandering into every other parameter on the
	// URL and attributing a finding to a vector that did not claim it.
	if v.InsertionPoint == "query" && len(v.Parameters) > 0 {
		args = append(args, "-p", strings.Join(v.Parameters, ","))
	}

	target, suppressedHeader, creds := sqliTargetAndCredentials(v, settings)
	args = append(args, target...)
	warnings = append(warnings, cmdiCredentialWarnings("sqlmap", creds)...)
	for _, header := range creds.Headers {
		args = append(args, "-H", header)
	}

	args = append(args, composeVectorSettings(tool, settings, suppressedHeader,
		map[string]bool{"cookie": true}, &warnings)...)

	// Framework owned, appended last so a stored setting cannot displace them.
	args = append(args,
		"--batch",            // no terminal to answer prompts from
		"--disable-coloring", // escape codes corrupt stored evidence
		// ALWAYS. sqlmap stores a session per target under --output-dir and RESTORES its verdict on
		// the next run instead of sending anything. Measured against 10.0.0.18: /tmp/sqlmap-out held
		// four host directories, some days old; four traces of one run were pure cache replays, six of
		// seven findings were verdicts restored from a scan twenty hours earlier, and one stored GET
		// ?q= injection was replayed as three findings across query, cookie and header vectors that
		// never ran. The oracle canary was a replay too: it "passed" in 871ms without a test request,
		// so the one control that proves sqlmap ran would pass identically with sqlmap broken or the
		// oracle switched off. Third tool in this codebase with this defect, after commix and ghauri.
		"--flush-session",
		"--report-json", reportPath,
		// A folder of this run, because a second run on the same host would flush the session of the first.
		"--output-dir", reportPath+".session",
		"-v", "0",
	)
	return args, warnings
}

// sqliTargetAndCredentials builds what sqlmap and ghauri share: the marked cookie or header this
// vector is about, next to the credentials every request needs. target is the header under test, in
// lower case, or empty.
func sqliTargetAndCredentials(v VectorInput, settings map[string]any) (args []string, target string,
	creds cmdiCredentials) {

	name := markableParam(v)
	if v.InsertionPoint == "header" {
		target = strings.ToLower(name)
	}
	creds = cmdiCredentialsFor(v, settings, target)
	cookies := strings.Join(creds.Cookies, "; ")
	switch v.InsertionPoint {
	case "cookie":
		cookies = mergeCookieHeader(cookies, name, v.valueFor(name))
	case "header":
		args = append(args, "-H", name+": "+sqliMarkedValue(v.valueFor(name)))
	}
	if cookies != "" {
		args = append(args, "--cookie", cookies)
	}
	return args, target, creds
}

// ComposeGhauri builds the ghauri argv. Same marker rules as sqlmap, verified separately on ghauri
// 1.4.3 rather than assumed from the shared heritage.
func ComposeGhauri(v VectorInput, settings map[string]any, reportPath string) ([]string, []string) {
	tool, _ := VectorToolByKey("ghauri")
	var warnings []string

	args := []string{"-u", sqliTargetURL(v)}

	if body := vectorRequestBody(v); body != "" {
		args = append(args, "--data", body)
	}
	if v.InsertionPoint == "query" && len(v.Parameters) > 0 {
		args = append(args, "-p", strings.Join(v.Parameters, ","))
	}

	target, targetHeader, creds := sqliTargetAndCredentials(v, settings)
	args = append(args, target...)
	warnings = append(warnings, cmdiCredentialWarnings("Ghauri", creds)...)

	// One --headers value and never a second -H: ghauri keeps only the last -H it is given, so an
	// operator's own header used to replace the marked one and the header under test was never sent.
	var headers []string
	for _, item := range settingValues(settings["header"]) {
		if item = strings.TrimSpace(item); item == "" {
			continue
		}
		if targetHeader != "" && headerNameOf(item) == targetHeader {
			warnings = append(warnings, "Left your own "+targetHeader+" header out, because this vector "+
				"is testing that header.")
			continue
		}
		headers = append(headers, item)
	}
	if headers = append(headers, creds.Headers...); len(headers) > 0 {
		args = append(args, "--headers", strings.Join(headers, `\n`))
	}

	args = append(args, composeVectorSettings(tool, settings, "",
		map[string]bool{"cookie": true, "header": true}, &warnings)...)

	// ghauri has no machine-readable report, so findings are read from stdout. --batch is what stops
	// it prompting "keep testing the others?" and blocking forever.
	//
	// --flush-session is not optional. ghauri's session is keyed by HOST rather than by URL and
	// parameter, so once it has recorded a verdict for ginandjuice.shop it replays that verdict for
	// every remaining vector on the host without sending a request. Measured: 53 vectors, 53 clean;
	// the same command with this flag reports
	// "category (GET) ... AND boolean-based blind - WHERE or HAVING clause".
	args = append(args, "--batch", "--flush-session")
	_ = reportPath
	return args, warnings
}

// ComposeSQLiDetector builds the SQLiDetector argv.
//
// It reads a FILE of URLs rather than taking one on the command line, so the runner writes that file
// first; the path arrives here already written. Only query vectors get this far, because eligibility
// has already ruled out everything else.
func ComposeSQLiDetector(v VectorInput, settings map[string]any, reportPath string) ([]string, []string) {
	tool, _ := VectorToolByKey("sqlidetector")
	var warnings []string

	args := []string{"/opt/SQLiDetector/sqlidetector.py", "-f", reportPath + ".urls"}

	// It has no cookie option, but its -H takes any header, one per line, and Cookie is a header.
	creds := cmdiCredentialsFor(v, settings, "")
	warnings = append(warnings, cmdiCredentialWarnings("SQLiDetector", creds)...)
	var headers []string
	if own := stringifySetting(settings["header"]); own != "" {
		headers = append(headers, own)
	}
	headers = append(headers, creds.Headers...)
	if len(creds.Cookies) > 0 {
		headers = append(headers, "Cookie: "+strings.Join(creds.Cookies, "; "))
	}
	if len(headers) > 0 {
		args = append(args, "-H", strings.Join(headers, `\n`))
	}
	args = append(args, composeVectorSettings(tool, settings, "",
		map[string]bool{"header": true}, &warnings)...)
	args = append(args, "-o", reportPath)
	return args, warnings
}

// sqliTargetURL builds the URL, marking a path segment when the vector is a path vector.
//
// The value stays in front of the marker: a payload appended to a real id reaches the query, and one
// that replaces it is answered 404. Measured: with the marker, sqlmap reports Parameter: #1* (URI).
func sqliTargetURL(v VectorInput) string {
	if v.InsertionPoint != "path" {
		return v.TargetURL()
	}
	return v.markPathSegment("*", false)
}

// sqlmapInconclusive catches the run sqlmap itself does not call clean: its first check saw a database
// error, and then none of its techniques confirmed it.
func sqlmapInconclusive(stdout string, row vectorRow) string {
	if !strings.Contains(stdout, "heuristic test turned out positive") {
		return ""
	}
	return "sqlmap's first check says this may be injectable, but none of its techniques confirmed it. " +
		"Raise its level or risk and run it again, or run Ghauri on this vector."
}

// parseSqlmapReport reads sqlmap's --report-json.
//
// The structure is {"success":bool,"data":[{"type_name":"TECHNIQUES","value":[{place,parameter,
// data:[{technique,title,payload}]}]}]}. One finding per TECHNIQUE, because "boolean-based blind"
// and "error-based" on the same parameter are different amounts of evidence and an operator triages
// them differently.
//
// The insertion point is taken from the VECTOR, not from sqlmap's place field, which reports a
// marked cookie as "(custom) HEADER". Filing every cookie finding under header would be wrong in the
// same way dalfox's cookie labelling was.
func parseSqlmapReport(stdout, report string, row vectorRow) []VectorFinding {
	var doc struct {
		Success bool `json:"success"`
		Data    []struct {
			TypeName string          `json:"type_name"`
			Value    json.RawMessage `json:"value"`
		} `json:"data"`
	}
	if json.Unmarshal([]byte(report), &doc) != nil {
		return nil
	}

	var findings []VectorFinding
	for _, entry := range doc.Data {
		if entry.TypeName != "TECHNIQUES" {
			continue
		}
		var places []struct {
			Place     string `json:"place"`
			Parameter string `json:"parameter"`
			Data      []struct {
				Technique string `json:"technique"`
				Title     string `json:"title"`
				Payload   string `json:"payload"`
			} `json:"data"`
		}
		if json.Unmarshal(entry.Value, &places) != nil {
			continue
		}
		for _, p := range places {
			for _, d := range p.Data {
				findings = append(findings, VectorFinding{
					VectorID:       row.ID,
					Tool:           "sqlmap",
					Kind:           d.Technique,
					Severity:       sqliSeverityFor(d.Technique),
					Confidence:     "confirmed by sqlmap",
					InsertionPoint: row.InsertionPoint,
					Param:          p.Parameter,
					Payload:        d.Payload,
					Method:         row.Method,
					URL:            row.EvidenceURL,
					Evidence:       d.Title,
					// sqlmap's place is kept as the detection method rather than as the insertion
					// point, so the disagreement is visible instead of silently overwriting ours.
					DetectionMethod: "sqlmap " + strings.ToLower(p.Place),
					InjectType:      d.Technique,
				})
			}
		}
	}
	return findings
}

// parseGhauriOutput reads ghauri's stdout. It has no machine-readable report, so the block it prints
// between "Parameter:" and the closing --- is the only structured thing available.
func parseGhauriOutput(stdout, report string, row vectorRow) []VectorFinding {
	var findings []VectorFinding
	var param, technique, title string

	for _, line := range strings.Split(stripANSI(stdout), "\n") {
		trimmed := strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(trimmed, "Parameter:"):
			param = strings.TrimSpace(strings.TrimPrefix(trimmed, "Parameter:"))
			technique, title = "", ""
		case strings.HasPrefix(trimmed, "Type:"):
			technique = strings.TrimSpace(strings.TrimPrefix(trimmed, "Type:"))
		case strings.HasPrefix(trimmed, "Title:"):
			title = strings.TrimSpace(strings.TrimPrefix(trimmed, "Title:"))
		case strings.HasPrefix(trimmed, "Payload:"):
			payload := strings.TrimSpace(strings.TrimPrefix(trimmed, "Payload:"))
			if param == "" || technique == "" {
				continue
			}
			findings = append(findings, VectorFinding{
				VectorID:        row.ID,
				Tool:            "ghauri",
				Kind:            technique,
				Severity:        sqliSeverityFor(technique),
				Confidence:      "confirmed by ghauri",
				InsertionPoint:  row.InsertionPoint,
				Param:           param,
				Payload:         payload,
				Method:          row.Method,
				URL:             row.EvidenceURL,
				Evidence:        title,
				DetectionMethod: "ghauri",
				InjectType:      technique,
			})
		}
	}
	return findings
}

// parseSQLiDetectorReport reads SQLiDetector's JSON, which is an array of [url, matched_error] pairs.
//
// Every row is reported as UNCONFIRMED. SQLiDetector has established that a database error message
// appeared in a response, which is a lead: the same error is produced by a parameter that is
// concatenated into a query and then correctly escaped later, and by an application that echoes its
// exception handler on any malformed input. That is why the tool's own description calls it a triage
// pass, and why the finding says so rather than claiming an injection.
func parseSQLiDetectorReport(stdout, report string, row vectorRow) []VectorFinding {
	var pairs [][]string
	if json.Unmarshal([]byte(report), &pairs) != nil {
		return nil
	}

	// One finding per DBMS error signature rather than per payload. Fourteen payloads against one
	// parameter routinely all match, and fourteen identical rows is a wall rather than a finding.
	seen := map[string]bool{}
	var findings []VectorFinding
	for _, pair := range pairs {
		if len(pair) < 2 {
			continue
		}
		injected, signature := pair[0], pair[1]
		if seen[signature] {
			continue
		}
		seen[signature] = true
		findings = append(findings, VectorFinding{
			VectorID:        row.ID,
			Tool:            "sqlidetector",
			Kind:            "error-signature",
			Severity:        "medium",
			Confidence:      "not confirmed. Check it with sqlmap or Ghauri",
			InsertionPoint:  row.InsertionPoint,
			Param:           strings.Join(row.Parameters, ","),
			Payload:         injected,
			Method:          row.Method,
			URL:             injected,
			Evidence:        "The page shows a database error: " + signature,
			DetectionMethod: "error-message match",
		})
	}
	return findings
}

// sqliSeverityFor grades by what the technique actually demonstrates. A stacked query means arbitrary
// statements execute; a time-based blind means one bit at a time and a slow afternoon. Both are
// findings, and treating them as the same severity makes the list useless for deciding what to do
// first.
func sqliSeverityFor(technique string) string {
	t := strings.ToLower(technique)
	switch {
	case strings.Contains(t, "stacked"):
		return "critical"
	case strings.Contains(t, "union"), strings.Contains(t, "error"):
		return "high"
	case strings.Contains(t, "boolean"), strings.Contains(t, "inline"):
		return "high"
	case strings.Contains(t, "time"):
		return "medium"
	}
	return "high"
}
