package utils

import (
	"bufio"
	"encoding/json"
	"strings"
)

// Reading what the three XSS scanners produced.
//
// Each returns a different shape and means something different by a finding, and the differences are
// preserved rather than flattened. dalfox v3 dropped its headless browser, so its V means "the
// payload reached an executable position in a PARSED response", not that anything ran. domdig's
// findings really did execute, in Chromium. Calling both "vulnerable" would overstate one and
// understate the other.

// parseDalfoxJSONL reads dalfox's jsonl report.
//
// The meta line is skipped: it is a summary, not a finding, and admitting it would add a row per
// vector that says nothing. The insertion point is taken from the VECTOR rather than from dalfox's
// location field, because a cookie target is reported as location "Header" (a cookie is a header on
// the wire) and storing that would file every cookie finding under the wrong heading.
func parseDalfoxJSONL(stdout, report string, vector vectorRow) []VectorFinding {
	var findings []VectorFinding
	scanner := bufio.NewScanner(strings.NewReader(report))
	scanner.Buffer(make([]byte, 0, 1024*1024), 8*1024*1024)

	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || !strings.HasPrefix(line, "{") {
			continue
		}
		var row struct {
			Type            string `json:"type"`
			Severity        string `json:"severity"`
			Confidence      string `json:"confidence"`
			Param           string `json:"param"`
			Payload         string `json:"payload"`
			Method          string `json:"method"`
			Data            string `json:"data"`
			Evidence        string `json:"evidence"`
			DetectionMethod string `json:"detection_method"`
			InjectType      string `json:"inject_type"`
			MessageStr      string `json:"message_str"`
			Request         string `json:"request"`
			Response        string `json:"response"`
			Meta            *struct {
				FindingsCount int `json:"findings_count"`
			} `json:"meta"`
		}
		if json.Unmarshal([]byte(line), &row) != nil || row.Meta != nil || row.Type == "" {
			continue
		}
		evidence := row.Evidence
		if evidence == "" {
			evidence = row.MessageStr
		}
		findings = append(findings, VectorFinding{
			VectorID:        vector.ID,
			Tool:            "dalfox",
			Kind:            row.Type,
			Severity:        strings.ToLower(row.Severity),
			Confidence:      row.Confidence,
			InsertionPoint:  vector.InsertionPoint,
			Param:           row.Param,
			Payload:         row.Payload,
			Method:          row.Method,
			URL:             row.Data,
			Evidence:        evidence,
			DetectionMethod: row.DetectionMethod,
			InjectType:      row.InjectType,
			RawRequest:      row.Request,
			RawResponse:     row.Response,
		})
	}
	return findings
}

// domdigReportOffsets locates every possible start of the -J report inside domdig's stdout.
//
// NOT strings.Index(stdout, "["), which is what this did first. domdig writes warnings through
// utils.printWarning, which prefixes them with a literal "[!] ", and -q does NOT silence those: 21
// of the 42 stored domdig traces begin "[!] 404" or "[!] Content type is not text/html". The first
// "[" in that stdout belongs to a warning, json.Unmarshal fails on it, and the run reports zero
// findings however many it really had. A crawl of a real page that meets one dead link and then
// finds an XSS is exactly the case that was being discarded.
//
// The report is console.log(prettifyJson(vulnsjar)) as the last thing before exit, and prettifyJson
// opens an array at column zero, so the report begins on a line that is exactly "[" or "[]".
// Matching a whole line also means a payload containing a bracket cannot be mistaken for the start
// of the report.
//
// EVERY candidate line is returned rather than the last one, because "the last one" is wrong in the
// other direction. Anything printed after the report whose trimmed line is exactly "[]" won it, the
// decode then succeeded on an empty array, and a run with real findings was recorded clean with
// those findings discarded. The caller chooses between the candidates by what they decode to.
func domdigReportOffsets(stdout string) []int {
	var offsets []int
	pos := 0
	for _, line := range strings.Split(stdout, "\n") {
		if t := strings.TrimSpace(line); t == "[" || t == "[]" {
			offsets = append(offsets, pos)
		}
		pos += len(line) + 1
	}
	return offsets
}

// domdigRow is one entry of domdig's -J report.
type domdigRow struct {
	Type      string `json:"type"`
	URL       string `json:"url"`
	Payload   string `json:"payload"`
	Element   string `json:"element"`
	Message   string `json:"message"`
	Confirmed *bool  `json:"confirmed"`
}

// domdigDecodeReport reads the -J array out of stdout, and says which of the three things happened.
//
// (nil, nil) means domdig never printed a report. Nothing was lost; the run may still be a refusal.
// (rows, nil) means the report was read, and len(rows) == 0 is a real clean scan.
// (nil, err) means A REPORT WAS PRINTED AND THIS BUILD COULD NOT READ IT. That is the one case that
// must never reach a caller as "no findings": findings may have been in there.
//
// A Decoder rather than json.Unmarshal over stdout[start:], which is what this did first. Unmarshal
// requires the whole remainder to be exactly one JSON value, so ANYTHING printed after the report
// failed it and the run reported zero findings however many it really had. The leading-warning case
// was fixed by matching the report line whole; this is the same defect at the other end.
// A Decoder stops at the close of the first value and leaves the rest of the stream alone.
//
// Candidates are tried from the LAST backwards, because the report is normally the last thing
// printed, and the first one that decodes to a NON-EMPTY array is the report: a stray "[]" printed
// after it decodes to nothing and cannot outrank real findings. An unreadable candidate outranks an
// empty one, so a truncated report followed by a stray "[]" is still reported as unreadable rather
// than turned into a clean scan.
func domdigDecodeReport(stdout string) ([]domdigRow, error) {
	offsets := domdigReportOffsets(stdout)
	var firstErr error
	empty := false
	for i := len(offsets) - 1; i >= 0; i-- {
		var rows []domdigRow
		if err := json.NewDecoder(strings.NewReader(stdout[offsets[i]:])).Decode(&rows); err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		if len(rows) > 0 {
			return rows, nil
		}
		empty = true
	}
	if firstErr != nil {
		return nil, firstErr
	}
	if empty {
		return []domdigRow{}, nil
	}
	return nil, nil
}

// parseDomdigJSON reads domdig's -J report off stdout. domdig has no --output flag, so stdout is the
// only channel, which is why -q is framework owned: progress chatter mixed into it cannot be parsed.
//
// A parse failure returns no findings here and is NOT the end of it: domdigIncomplete decodes the
// same report and reports the vector untested, so a report this build cannot read can never be
// recorded as a clean scan.
func parseDomdigJSON(stdout, report string, vector vectorRow) []VectorFinding {
	rows, err := domdigDecodeReport(stdout)
	if err != nil {
		return nil
	}

	var findings []VectorFinding
	for _, row := range rows {
		// domdig's own definition: confirmed means the URL contained the payload, so the route from
		// input to execution is established. Unconfirmed still means the payload EXECUTED in a real
		// browser, which is stronger evidence than dalfox's V, and it is recorded as such rather than
		// discarded.
		confidence := "confirmed"
		if row.Confirmed != nil && !*row.Confirmed {
			confidence = "executed, route not established"
		}
		findings = append(findings, VectorFinding{
			VectorID:        vector.ID,
			Tool:            "domdig",
			Kind:            row.Type,
			Severity:        "high",
			Confidence:      confidence,
			InsertionPoint:  vector.InsertionPoint,
			Param:           row.Element,
			Payload:         row.Payload,
			Method:          vector.Method,
			URL:             row.URL,
			Evidence:        row.Message,
			DetectionMethod: "browser-execution",
		})
	}
	return findings
}

// parseXSSFuzzOutput reads xssFuzz's plain text.
//
// xssFuzz has no machine readable format at all: -o writes the same lines it prints. The three that
// carry a result are the parameter verdict, the payload that came back whole and the payload that
// raised an alert, and they are matched on their literal wording because there is nothing else to
// match on. One parameter is one finding, holding the strongest of the three.
func parseXSSFuzzOutput(stdout, report string, vector vectorRow) []VectorFinding {
	var findings []VectorFinding
	at := map[string]int{}
	add := func(param, line string) *VectorFinding {
		at[param] = len(findings)
		findings = append(findings, VectorFinding{
			VectorID: vector.ID, Tool: "xssfuzz", Kind: "R", Severity: "medium",
			// Deliberately not called a vulnerability. Without -V, xssFuzz has established that a
			// dangerous character survived, not that anything executed.
			Confidence:     "reflected, dangerous characters unfiltered",
			InsertionPoint: vector.InsertionPoint,
			Param:          param,
			Method:         vector.Method,
			// The fixed probe behind the parameter verdict, until a whole payload replaces it.
			Payload:         xssFuzzProbe,
			URL:             withQueryParam(vector.toInput().TargetURL(), param, xssFuzzProbe),
			Evidence:        line,
			DetectionMethod: "reflection",
		})
		return &findings[len(findings)-1]
	}

	for _, line := range strings.Split(stdout, "\n") {
		line = strings.TrimSpace(stripANSI(line))
		switch {
		case strings.Contains(line, "not handling dangerous characters properly"):
			param := betweenWords(line, "Parameter ", " not handling")
			if _, seen := at[param]; param != "" && !seen {
				add(param, line)
			}
		case strings.Contains(line, "XSS Validated ") || strings.Contains(line, "Got Something! "):
			param, payload, proof := xssFuzzProof(line, vector.Parameters, vector.EvidenceURL)
			if param == "" {
				continue
			}
			i, seen := at[param]
			if !seen {
				add(param, line)
				i = at[param]
			}
			f := &findings[i]
			validated := strings.Contains(line, "XSS Validated ")
			// The first payload is enough, and the browser's word beats the text match.
			if f.Kind == "V" || (f.Payload != xssFuzzProbe && !validated) {
				continue
			}
			f.Payload, f.URL, f.Evidence = payload, proof, line
			if validated {
				f.Kind, f.Severity = "V", "high"
				f.Confidence, f.DetectionMethod = "validated in a browser", "browser-execution"
			}
		}
	}
	return findings
}

// xssFuzzProbe is the string xssFuzz's first request looks for in the page.
const xssFuzzProbe = "><randomstring"

// xssFuzzProof reads the address xssFuzz printed. The payload in it is not encoded and can hold spaces
// and ampersands, so it is cut out by position and the address is rebuilt with it encoded.
func xssFuzzProof(line string, params []string, observed string) (param, payload, proof string) {
	_, address, found := strings.Cut(line, "http")
	if !found {
		return "", "", ""
	}
	address = "http" + address
	for _, name := range params {
		for _, before := range []string{"?", "&"} {
			head, value, found := strings.Cut(address, before+name+"=")
			if !found {
				continue
			}
			// Every generated payload starts with this word. A payload file of the user's own has no such
			// mark, and then only a vector with one parameter says which value was replaced.
			if !strings.HasPrefix(value, "randomstring") && len(params) > 1 {
				continue
			}
			rest := ""
			others := append([]string{}, params...)
			for other := range observedQueryValues(observed) {
				others = append(others, other)
			}
			for _, other := range others {
				if i := strings.Index(value, "&"+other+"="); i >= 0 {
					value, rest = value[:i], value[i:]+rest
				}
			}
			return name, value, withQueryParam(head+before+name+"=x"+rest, name, value)
		}
	}
	return "", "", ""
}

// xssFuzzIncomplete reads the one line xssFuzz prints when an exception ends the run, or when the browser
// could not open a page. It exits 0 all the same, so without this a lost connection or a browser that did
// not start is a clean result.
func xssFuzzIncomplete(stdout, report string) string {
	unchecked := ""
	for _, line := range strings.Split(stripANSI(stdout), "\n") {
		line = strings.TrimSpace(line)
		if why, found := strings.CutPrefix(line, "[-] Error: "); found {
			return "xssFuzz stopped early: " + why
		}
		if why, found := strings.CutPrefix(line, "[-] Browser check failed: "); found {
			unchecked = "The browser could not open every page, so not every payload was checked: " + why
		}
	}
	return unchecked
}

// dalfoxIncomplete reads the meta line that parseDalfoxJSONL deliberately skips, and reports whether
// dalfox says it gave up.
//
// The meta line is a summary rather than a finding, which is why the finding parser ignores it. But
// it is also the ONLY place dalfox records that a run was abandoned:
//
//	{"meta":{"findings_count":0,"incomplete":true,"target_summary":[{"status":"incomplete",
//	  "error_code":"SESSION_LOST","error_message":"--session-check pattern did not match ..."}]}}
//
// Skipping the line meant skipping that, and 53 abandoned vectors were recorded as clean against an
// application that documents four separate XSS on its own /vulnerabilities page. dalfox was not
// wrong and it was not silent. Nobody was reading it.
func dalfoxIncomplete(stdout, report string) string {
	scanner := bufio.NewScanner(strings.NewReader(report))
	scanner.Buffer(make([]byte, 0, 1024*1024), 8*1024*1024)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if !strings.HasPrefix(line, "{") {
			continue
		}
		var row struct {
			Meta *struct {
				Incomplete    bool `json:"incomplete"`
				TargetSummary []struct {
					Status       string `json:"status"`
					ErrorCode    string `json:"error_code"`
					ErrorMessage string `json:"error_message"`
				} `json:"target_summary"`
			} `json:"meta"`
		}
		if json.Unmarshal([]byte(line), &row) != nil || row.Meta == nil || !row.Meta.Incomplete {
			continue
		}
		// The per-target reason is the useful one. "incomplete" on its own tells an operator that
		// something went wrong but not what to change, and SESSION_LOST tells them to refresh the
		// token before believing any of it.
		for _, target := range row.Meta.TargetSummary {
			if target.ErrorCode != "" || target.ErrorMessage != "" {
				reason := target.ErrorCode
				if target.ErrorMessage != "" {
					if reason != "" {
						reason += ": "
					}
					reason += target.ErrorMessage
				}
				return reason
			}
		}
		return "dalfox reported that the scan is incomplete and gave no reason. It does this when its request limit or its time limit is reached"
	}
	return ""
}
