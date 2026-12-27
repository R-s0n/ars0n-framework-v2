package utils

import (
	"encoding/json"
	"regexp"
	"slices"
	"strings"
)

// Reading what the three injection scanners produced.
//
// Only TInjA has a machine-readable report. commix and SSTImap print their results and nothing else,
// so their findings are matched on the wording they use, and the wording is quoted in each function
// so a future version that changes it can be compared against what was actually seen.

// parseCommixOutput reads commix's stdout.
//
// The line that matters reads, verbatim:
//
//	[info] GET parameter 'name' appears to be injectable via (results-based) classic command
//	injection technique.
//
// with "Cookie parameter", "POST parameter" and "HTTP Header parameter" as the other observed
// openings. A command injection is remote code execution, so anything confirmed here is critical.
func parseCommixOutput(stdout, report string, row vectorRow) []VectorFinding {
	var findings []VectorFinding
	seen := map[string]bool{}

	for _, line := range strings.Split(stripANSI(stdout), "\n") {
		line = strings.TrimSpace(line)
		if !strings.Contains(line, "appears to be injectable") {
			continue
		}

		// "GET parameter 'name' appears to be injectable via (results-based) classic ..."
		param := betweenWords(line, "'", "'")
		technique := strings.TrimSpace(betweenWords(line, "injectable via ", " technique"))
		if technique == "" {
			technique = "command injection"
		}
		if seen[param+technique] {
			continue
		}
		seen[param+technique] = true

		findings = append(findings, VectorFinding{
			VectorID: row.ID,
			Tool:     "commix",
			Kind:     technique,
			// Command injection is arbitrary code execution on the host. There is no version of this
			// that is not the most serious thing in the report.
			Severity:   "critical",
			Confidence: "confirmed by commix",
			// From the VECTOR, not from commix's own wording. It reports a marked cookie as a Cookie
			// parameter but a path injection as a GET parameter, and filing that under query would be
			// wrong in the way dalfox's cookie labelling was.
			InsertionPoint:  row.InsertionPoint,
			Param:           param,
			Method:          row.Method,
			URL:             row.EvidenceURL,
			Evidence:        line,
			DetectionMethod: "commix " + technique,
			InjectType:      "os-command",
		})
	}
	return findings
}

// sstimapIncomplete spots a run that tested nothing, or not everything. SSTImap says "not injectable" and
// exits 0 also when no template engine or technique has the name in the settings, and when the target does
// not answer.
func sstimapIncomplete(stdout, report string) string {
	text := stripANSI(stdout)
	if strings.Contains(text, "Error: max retries exceeded for a connection") {
		return "The target did not answer every request."
	}
	if strings.Contains(text, "appear to be not injectable") && !strings.Contains(text, " plugin is testing ") {
		return "It ran no test at all. Check \"Template engine to test\", \"Techniques\" and \"Inputs to test\" " +
			"in the settings of SSTImap."
	}
	return ""
}

// tinjaIncomplete spots a run that TInjA ended early. It exits 0 also when the target does not answer, when
// the answers change to an error page halfway, and when its browser does not start.
func tinjaIncomplete(stdout, report string) string {
	for _, line := range strings.Split(stripANSI(stdout), "\n") {
		_, why, failed := strings.Cut(line, "[ERR] ")
		if !failed || strings.Contains(why, "Error closing page") {
			continue
		}
		if why, inBrowser := strings.CutPrefix(why, "runHTMLinHeadless: Error opening page: "); inBrowser {
			return "The browser could not open the page, so client-side injection was not tested. " + strings.TrimSpace(why)
		}
		return strings.TrimSpace(why)
	}
	return ""
}

// commixIncomplete spots a run that reached no verdict. Commix exits 0 whatever happens: also when the
// target does not answer or answers with an error page, when a tamper script does not exist, and when it
// crashes.
func commixIncomplete(stdout, report string) string {
	text := stripANSI(stdout)
	if _, trace, crashed := strings.Cut(text, "Unhandled exception occurred"); crashed {
		reason := ""
		for _, line := range strings.Split(trace, "\n") {
			if commixException.MatchString(line) {
				reason = " " + strings.TrimSpace(line)
			}
		}
		return "Commix crashed." + reason
	}
	if strings.Contains(text, "do not appear to be injectable") || strings.Contains(text, "appears to be injectable") ||
		strings.Contains(text, "are not present within the given request data") {
		return ""
	}
	if _, code, stopped := strings.Cut(text, "Do you want to ignore HTTP response code '"); stopped {
		code, _, _ = strings.Cut(code, "'")
		return "The target answered with HTTP " + code + ", and Commix stops there. If this page always does " +
			"that, enter " + code + " in \"Ignore these status codes\", then run it again."
	}
	for _, line := range slices.Backward(strings.Split(text, "\n")) {
		if _, why, found := strings.Cut(line, "[critical] "); found {
			return "It stopped before it tested anything. " + strings.TrimSpace(why)
		}
	}
	return "It ended without a result. " + tailOf(text)
}

var commixException = regexp.MustCompile(`^[A-Za-z_.]+(Error|Exception|Exit)\b`)

var commixTested = regexp.MustCompile(`Setting (.*?) ?parameter '([^']+)' for tests`)

// commixMissedInput reports a parameter of the vector that commix never sent a payload in. It says so in
// passing and then ends like any other run: it did not find the name in the request, or it took the name
// for an HTTP header, which it does with host, referer and user-agent when its image is an old one.
func commixMissedInput(stdout string, row vectorRow) string {
	if row.InsertionPoint != "query" && row.InsertionPoint != "body" {
		return ""
	}
	text := stripANSI(stdout)
	tested, asHeader := map[string]bool{}, map[string]bool{}
	for _, m := range commixTested.FindAllStringSubmatch(text, -1) {
		if m[1] == "HTTP Header" {
			asHeader[strings.ToLower(m[2])] = true
		} else {
			tested[strings.ToLower(m[2])] = true
		}
	}
	notFound := ""
	for _, line := range strings.Split(text, "\n") {
		if strings.Contains(line, "Provided parameter") && strings.Contains(line, " not inside the ") {
			notFound += betweenWords(line, "'", "'") + ","
		}
	}
	for _, param := range row.Parameters {
		name := strings.ToLower(param)
		switch {
		case tested[name]:
		case asHeader[name]:
			return "commix tested an HTTP header called " + param + " and not the " + row.InsertionPoint +
				" parameter. Rebuild the commix container, or test this parameter with another tool."
		case strings.Contains(","+strings.ReplaceAll(notFound, " ", ""), ","+param+","):
			return "commix did not find the parameter " + param + " in the request it was given, so it " +
				"sent no payload in it."
		}
	}
	return ""
}

// parseSSTImapOutput reads SSTImap's stdout.
//
// Its result block reads:
//
//	[+] SSTImap identified the following injection point:
//	  Query parameter: name
//	  Engine: Jinja2
//	  Injection: ...
//	  Context: text
//	  OS: linux
//	  Technique: render
//	  Capabilities: ...
//
// The engine name is the useful part: "Jinja2" tells an operator which payloads and which sandbox
// escape to reach for, and it is the thing tplmap's successor exists to work out.
func parseSSTImapOutput(stdout, report string, row vectorRow) []VectorFinding {
	text := stripANSI(stdout)
	if !strings.Contains(text, "identified the following injection point") {
		return nil
	}

	engine, technique, context, capabilities, point, payload := "", "", "", "", "", ""
	for _, line := range strings.Split(text, "\n") {
		trimmed := strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(trimmed, "Engine:"):
			engine = strings.TrimSpace(strings.TrimPrefix(trimmed, "Engine:"))
		case strings.HasPrefix(trimmed, "Injection:"):
			payload = sstimapPayload(strings.TrimPrefix(trimmed, "Injection:"))
		case strings.HasPrefix(trimmed, "Technique:"):
			technique = strings.TrimSpace(strings.TrimPrefix(trimmed, "Technique:"))
		case strings.HasPrefix(trimmed, "Context:"):
			context = strings.TrimSpace(strings.TrimPrefix(trimmed, "Context:"))
		case strings.HasPrefix(trimmed, "Capabilities:"):
			capabilities = strings.TrimSpace(strings.TrimPrefix(trimmed, "Capabilities:"))
		case strings.Contains(trimmed, "parameter:"):
			point = strings.TrimSpace(betweenWords(trimmed, "parameter:", "\n"))
		}
	}
	if engine == "" {
		engine = "unknown engine"
	}
	if point == "" {
		point = strings.Join(row.Parameters, ",")
	}

	evidence := "SSTImap identified " + engine
	if context != "" {
		evidence += " in a " + context + " context"
	}
	if capabilities != "" {
		evidence += ". Capabilities: " + capabilities
	}
	if technique != "" {
		evidence += ". Technique: " + technique
	}

	return []VectorFinding{{
		VectorID: row.ID,
		Tool:     "sstimap",
		Kind:     "template-injection",
		// Server-side template injection reaches code execution on most engines, and SSTImap reports
		// which capabilities it actually confirmed, which is quoted in the evidence.
		Severity:        "critical",
		Confidence:      "confirmed by SSTImap, engine " + engine,
		InsertionPoint:  row.InsertionPoint,
		Param:           point,
		Payload:         payload,
		Method:          row.Method,
		URL:             row.EvidenceURL,
		Evidence:        evidence,
		DetectionMethod: "sstimap " + technique,
		InjectType:      engine,
	}}
}

// sstimapPayload turns the injection SSTImap reports, which has a * where the code goes, into one that
// renders 49 on the page. SSTImap does not print the payloads it sent.
func sstimapPayload(injection string) string {
	injection = strings.ReplaceAll(strings.TrimSpace(injection), `\n`, "\n")
	if strings.Count(injection, "*") != 1 {
		return ""
	}
	return strings.Replace(injection, "*", "7*7", 1)
}

// tinjaReport is one line of TInjA's JSONL. The first line is a run summary and carries no id or
// parameters; the rest are one per URL.
type tinjaReport struct {
	ID                  int    `json:"id"`
	URL                 string `json:"url"`
	IsWebpageVulnerable bool   `json:"isWebpageVulnerable"`
	Certainty           string `json:"certainty"`
	Default             struct {
		StatusCode int    `json:"statusCode"`
		Request    string `json:"request"`
		Response   string `json:"response"`
	} `json:"default"`
	Parameters []struct {
		Name                  string   `json:"name"`
		Type                  string   `json:"type"`
		DefaultValues         []string `json:"defaultValues"`
		IsParameterVulnerable bool     `json:"isParameterVulnerable"`
		Certainty             string   `json:"certainty"`
		IdentifiedEngine      string   `json:"identifiedEngine"`
		Reflections           []struct {
			ReflectionType string `json:"ReflectionType"`
			Preceding      string `json:"Preceding"`
			Subsequent     string `json:"Subsequent"`
		} `json:"reflections"`
		Requests []tinjaRequest `json:"requests"`
	} `json:"parameters"`
}

// tinjaRequest is one payload TInjA sent, with the exchange it caused.
type tinjaRequest struct {
	Conclusion string `json:"conclusion"`
	Polyglot   string `json:"polyglot"`
	Request    string `json:"request"`
	Response   string `json:"response"`
}

// tinjaProof picks the exchange that shows the injection best. Once TInjA has named the engine that is
// its last payload, which is written for that engine. Otherwise it is the first one the page changed
// by more than HTML encoding it.
func tinjaProof(requests []tinjaRequest, engine string) tinjaRequest {
	var proof tinjaRequest
	named := engine != "" && engine != "unknown"
	for _, r := range requests {
		if !strings.Contains(r.Conclusion, "rendered in a modified way") {
			continue
		}
		if named || (proof.Polyglot == "" && !strings.Contains(r.Conclusion, "(HTML encoded)")) {
			proof = r
		}
	}
	return proof
}

// parseTInjAReport reads TInjA's JSONL report, one finding per vulnerable parameter.
//
// The certainty is kept as TInjA states it. It grades Very High down to Very Low, and a Very Low is
// a polyglot that produced a suspicious response rather than an engine it could name, so flattening
// them all to "vulnerable" would put a guess next to a confirmed Jinja2 sandbox.
func parseTInjAReport(stdout, report string, row vectorRow) []VectorFinding {
	var findings []VectorFinding

	for _, line := range strings.Split(report, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || !strings.HasPrefix(line, "{") {
			continue
		}
		var doc tinjaReport
		if json.Unmarshal([]byte(line), &doc) != nil || len(doc.Parameters) == 0 {
			continue
		}

		for _, p := range doc.Parameters {
			if !p.IsParameterVulnerable {
				continue
			}
			engine := p.IdentifiedEngine
			if engine == "" {
				engine = "unidentified engine"
			}
			var context string
			if len(p.Reflections) > 0 {
				context = " reflected in the " + strings.ToLower(p.Reflections[0].ReflectionType)
			}
			proof := tinjaProof(p.Requests, p.IdentifiedEngine)
			findings = append(findings, VectorFinding{
				VectorID:       row.ID,
				Tool:           "tinja",
				Kind:           "template-injection",
				Severity:       tinjaSeverityFor(p.Certainty),
				Confidence:     p.Certainty + " certainty, engine " + engine,
				InsertionPoint: row.InsertionPoint,
				Param:          p.Name,
				Payload:        proof.Polyglot,
				Method:         row.Method,
				URL:            doc.URL,
				Evidence: "TInjA identified " + engine + " in the " + strings.ToLower(p.Type) +
					" parameter " + p.Name + context + ".",
				DetectionMethod: "tinja polyglot",
				InjectType:      engine,
				// doc.Default is TInjA's UNPAYLOADED BASELINE PROBE, not the request that found this.
				// Storing it made every TInjA finding classify as CAPTURED, the strongest evidence
				// class, while carrying bytes that prove nothing. A real stored row: a POST-body
				// finding on parameter "email" carried
				//   raw_request  "GET /api/Users HTTP/1.1 / User-Agent: TInjA v1.2.0"
				// with no body, no payload and no credentials, and raw_response "HTTP/1.1 400 Bad
				// Request". Because RawRequest was non-empty, withFindingEvidence returned early and
				// no reconstruction was ever composed, so the finding could not be triaged at all.
				//
				// So only an exchange that carried a payload is stored. Without one this stays empty
				// and the framework composes a request from the vector and marks it COMPOSED.
				RawRequest:  proof.Request,
				RawResponse: proof.Response,
			})
		}
	}
	return findings
}

// tinjaSeverityFor maps TInjA's certainty onto severity.
//
// A named engine at Very High certainty is a confirmed template injection, which on most engines is
// code execution. Below that TInjA is reporting that a polyglot disturbed the response without
// being able to say which engine did it, and that is a lead.
func tinjaSeverityFor(certainty string) string {
	switch strings.ToLower(strings.TrimSpace(certainty)) {
	case "very high":
		return "critical"
	case "high":
		return "high"
	case "medium":
		return "medium"
	}
	return "low"
}
