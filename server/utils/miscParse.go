package utils

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strings"
)

// Reading what the Miscellaneous tools produced.

var (
	// Measured from the report file Upload_Bypass writes, which is the trustworthy source. Its stdout
	// echoes the configured success message back in a "User Options" block before every module, and
	// matching on the word "success" anywhere would turn that echo into a finding on every run.
	uploadReportPattern = regexp.MustCompile(
		`(?i)file uploaded successfully with the extension:\s*b?['"]?([^'"\r\n]+)['"]?`)
	// The stdout form, used only when the report is missing.
	uploadStdoutPattern = regexp.MustCompile(
		`(?i)\[\+\]\s*file uploaded successfully with:\s*(\S+)`)
	uploadModulePattern = regexp.MustCompile(`(?im)^\s*Module:\s*(.+)$`)

	// jwt_tool prints one of these per forged token IT ACTUALLY SENT. The "Response Code" part is
	// what makes it a request rather than a decode: the offline form of the same line reads
	// `jwttool_<id> - EXPLOIT: "alg":"none" - this is an exploit targeting...` and never mentions a
	// response, because nothing was sent. Keying on this is what keeps an offline run, which forges
	// tokens perfectly happily with no server involved, from reporting authentication bypass.
	jwtResponsePattern = regexp.MustCompile(
		`^jwttool_[0-9a-f]+\s+(.*?)\s+Response Code:\s*(\d{3}),\s*(\d+) bytes`)
	// The canary hit, which is the only thing that says the server TREATED the forgery as valid.
	jwtCanaryPattern = regexp.MustCompile(`(?i)^\[\+\]\s*FOUND\s+(.*?)\s+in response`)
	// Measured: "[+] secret is the CORRECT key!"
	jwtCrackPattern = regexp.MustCompile(`(?i)^\[\+\]\s*(.+?)\s+is the CORRECT key`)
)

// parseUploadBypassOutput reads what Upload_Bypass proved.
//
// A bypass is only interesting because a file the server said it would refuse is now sitting on it,
// so the filename that got through is the finding.
func parseUploadBypassOutput(stdout, report string, row vectorRow) []VectorFinding {
	source := stripANSI(report)
	pattern := uploadReportPattern
	if strings.TrimSpace(source) == "" {
		source = stripANSI(stdout)
		pattern = uploadStdoutPattern
	}

	// The report is written as a block per success: the filename line, then Content-Type, then the
	// module that produced it. Splitting on the rule between blocks keeps a filename with its module.
	var findings []VectorFinding
	seen := map[string]bool{}
	for _, block := range strings.Split(source, "----------------") {
		match := pattern.FindStringSubmatch(block)
		if match == nil {
			continue
		}
		filename := strings.TrimSpace(match[1])
		if filename == "" || seen[filename] {
			continue
		}
		seen[filename] = true

		module := ""
		if found := uploadModulePattern.FindStringSubmatch(block); found != nil {
			module = strings.TrimSpace(found[1])
		}

		evidence := "Uploaded " + filename
		if module != "" {
			evidence += " using the " + module + " technique"
		}

		findings = append(findings, VectorFinding{
			VectorID: row.ID,
			Tool:     "upload-bypass",
			Kind:     "upload-restriction-bypass",
			Severity: "high",
			Confidence: "The server accepted a file it should refuse. Open the uploaded file to check that it " +
				"is really stored and can be reached.",
			InsertionPoint:  row.InsertionPoint,
			Method:          row.Method,
			URL:             row.EvidenceURL,
			Payload:         filename,
			Evidence:        evidence,
			DetectionMethod: "upload_bypass",
			InjectType:      module,
			IsGraphQLTarget: row.IsGraphQLTarget,
		})
	}
	return findings
}

// jwtToolIncomplete says why jwt_tool stopped before it tried everything. It prints the reason and exits
// 1, and the token itself was then reported as the only result.
func jwtToolIncomplete(stdout, report string) string {
	text := stripANSI(stdout)
	switch {
	case strings.Contains(text, "No substitution occurred"):
		return "It sent nothing, because no cookie or header it was given holds the token. Put the " +
			"token in this tool's Cookies or Header setting, then run it again."
	case strings.Contains(text, "Too many tokens!"):
		return "It sent nothing, because its settings hold a token in more than one place. Leave it in " +
			"the Cookies setting, the Header setting or the POST data, and remove it from the others."
	case strings.Contains(text, "[-] Invalid token:"):
		_, why, _ := strings.Cut(text, "[-] Invalid token:")
		return "It could not read this token: " + tailOf(why)
	case strings.Contains(text, "No dictionary file loaded"):
		return "It could not read the word list, so the secret was not guessed. Check the path."
	case strings.Contains(text, "Could not load key file"):
		return "It could not read the key file, so the secret was not guessed. Check the path."
	case strings.Contains(text, "[-] File not found"):
		return "It could not read the public key, so not every check ran. Check the path."
	// It asks whether to go on at this point and gets no answer, so the checks never start.
	case strings.Contains(text, "Valid and missing token requests return the same Status Code"):
		return "The page answers with the same status code with and without the token. Set \"Text that " +
			"shows the token was accepted\", then run it again."
	case strings.Contains(text, "Original token not working after invalid submission"):
		return "The target stopped accepting the original token after a changed one was sent. Record a " +
			"new login, then run it again."
	}
	return ""
}

// jwtAnswer is one request that jwt_tool sent. canary is the text it found in the page, if any.
type jwtAnswer struct{ sent, code, bytes, canary string }

const jwtBrokenSignature = "Broken signature"

// original reports whether the request carried the unchanged token, which the target has to accept.
func (a jwtAnswer) original() bool {
	return hasAnyPrefix(a.sent, []string{"Sending token", "Prescan: original token",
		"Prescan: repeat original token", "Persistence check"})
}

func (a jwtAnswer) withoutToken() bool { return a.sent == "Prescan: no token" }

// accepted reports whether the target took a changed token. looksFor is the text that shows it. Without
// one a 2xx has to do, and then nothing is proved.
func (a jwtAnswer) accepted(looksFor string) bool {
	return !a.original() && !a.withoutToken() &&
		(a.canary != "" || looksFor == "" && strings.HasPrefix(a.code, "2"))
}

func jwtAnswers(stdout string) (answers []jwtAnswer) {
	canary := ""
	for _, line := range strings.Split(stripANSI(stdout), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		// The canary line comes immediately before the line naming what was sent.
		if match := jwtCanaryPattern.FindStringSubmatch(line); match != nil {
			canary = strings.TrimSpace(match[1])
			continue
		}
		if match := jwtResponsePattern.FindStringSubmatch(line); match != nil {
			// The standard checks name an attack as `Null signature (-X n)`, the attack alone does not, and
			// they break the signature twice.
			sent, _, _ := strings.Cut(strings.TrimSpace(match[1]), " (-X ")
			if sent == "Prescan: Broken signature" {
				sent = jwtBrokenSignature
			}
			answers = append(answers, jwtAnswer{sent: sent, code: match[2], bytes: match[3], canary: canary})
		}
		canary = ""
	}
	return answers
}

// jwtInconclusive compares the answers to the original token and to no token at all. Unless the target
// tells those two apart, the answer to a changed token says nothing.
func jwtInconclusive(stdout string, row vectorRow) string {
	answers := jwtAnswers(stdout)
	accepted := slices.ContainsFunc(answers, func(a jwtAnswer) bool { return a.accepted(row.LooksFor) })
	for _, a := range answers {
		switch {
		case a.withoutToken() && a.canary != "":
			return "The page shows " + a.canary + " without a token too, so it does not show that a token " +
				"was accepted. Set a text that only a logged-in user sees, then run it again."
		case !a.original() || accepted:
		case row.LooksFor != "" && a.canary == "":
			return "The page does not show \"" + row.LooksFor + "\" with the original token either (HTTP " +
				a.code + "). The token may have expired. Record a new login or set another text, then run " +
				"it again."
		case a.code == "401" || a.code == "403":
			return "The target refuses the original token too (HTTP " + a.code + "), so it refuses every " +
				"changed one. Record a new login, then run it again."
		}
	}
	return ""
}

// jwtCrackedKeys are the secrets jwt_tool recovered. A long one is on a line of its own.
func jwtCrackedKeys(text string) (keys []string) {
	lines := strings.Split(text, "\n")
	for i, line := range lines {
		key := ""
		if match := jwtCrackPattern.FindStringSubmatch(strings.TrimSpace(line)); match != nil {
			key = strings.TrimSpace(match[1])
		} else if strings.Contains(line, "[+] CORRECT key found:") && i+1 < len(lines) {
			key = strings.TrimSpace(lines[i+1])
		}
		if key != "" && !slices.Contains(keys, key) {
			keys = append(keys, key)
		}
	}
	return keys
}

// jwtOfflineNotes says what the checks that send nothing came to, when they found nothing.
func jwtOfflineNotes(text string) string {
	notes := ""
	if strings.Contains(text, "[-] Key not in dictionary") {
		notes += "The word list was tried and does not contain the secret. "
	}
	if strings.Contains(text, " is not the correct key") {
		notes += "The password or key that was tried is not the secret. "
	}
	if strings.Contains(text, " Signature is VALID") {
		notes += "The signature belongs to the public key. "
	}
	if strings.Contains(text, " Signature is INVALID") {
		notes += "The signature does not belong to the public key. "
	}
	return notes
}

// parseJWTToolOutput reads jwt_tool's stdout.
//
// The distinction that decides everything here is between what jwt_tool OBSERVED about a token and
// what a SERVER did with one. It will happily forge a valid-looking alg:none token with no network
// access at all, and printing that is not a finding. Only a line carrying a response separates the
// two, and only a canary hit turns "the server answered 200" into "the server accepted it".
func parseJWTToolOutput(stdout, report string, row vectorRow) []VectorFinding {
	text := stripANSI(stdout)

	var findings []VectorFinding
	for _, key := range jwtCrackedKeys(text) {
		findings = append(findings, VectorFinding{
			VectorID: row.ID,
			Tool:     "jwt-tool",
			Kind:     "jwt-weak-secret",
			Severity: "critical",
			Confidence: "The signing secret is known, so anyone who has it can create valid tokens with any " +
				"content.",
			InsertionPoint:  row.InsertionPoint,
			Method:          row.Method,
			URL:             row.EvidenceURL,
			Payload:         key,
			Evidence:        "Signing key recovered: " + key,
			DetectionMethod: "jwt_tool",
			IsGraphQLTarget: row.IsGraphQLTarget,
		})
	}

	answers := jwtAnswers(stdout)
	// A text that is there without a token proves nothing.
	public := slices.ContainsFunc(answers, func(a jwtAnswer) bool { return a.withoutToken() && a.canary != "" })
	// A target that does not check the signature takes every changed token, which is one hole and not
	// hundreds.
	unchecked := slices.ContainsFunc(answers, func(a jwtAnswer) bool {
		return a.sent == jwtBrokenSignature && a.canary != ""
	})
	var unconfirmed []string
	seen := map[string]bool{}
	for _, a := range answers {
		if public || !a.accepted(row.LooksFor) || seen[a.sent] || unchecked && a.sent != jwtBrokenSignature {
			continue
		}
		seen[a.sent] = true
		if a.canary != "" {
			evidence := a.sent + " was accepted (HTTP " + a.code + ", the answer contains " + a.canary + ")"
			if unchecked {
				evidence += ". The target does not check the signature, so it accepts any content."
			}
			findings = append(findings, VectorFinding{
				VectorID: row.ID,
				Tool:     "jwt-tool",
				Kind:     "jwt-accepted-forgery",
				Severity: "critical",
				Confidence: "The server accepted a changed token: the answer contains " + a.canary +
					", which only a logged-in user should see.",
				InsertionPoint:  row.InsertionPoint,
				Method:          row.Method,
				URL:             firstNonEmpty(row.SentTo, row.EvidenceURL),
				Payload:         a.sent,
				Evidence:        evidence,
				DetectionMethod: "jwt_tool",
				InjectType:      a.sent,
				IsGraphQLTarget: row.IsGraphQLTarget,
			})
			continue
		}

		// A 2xx with no canary to check it against. Collected and reported once for the whole run
		// rather than once per attack, because an endpoint that answers 2xx to everything would
		// otherwise produce a screenful of identical criticals that all mean "we do not know".
		unconfirmed = append(unconfirmed, a.sent+" (HTTP "+a.code+", "+a.bytes+" bytes)")
	}

	if n := len(unconfirmed) - 20; n > 0 {
		unconfirmed = append(unconfirmed[:20], fmt.Sprintf("and %d more", n))
	}
	if len(unconfirmed) > 0 {
		findings = append(findings, VectorFinding{
			VectorID: row.ID,
			Tool:     "jwt-tool",
			Kind:     "jwt-forgery-not-rejected",
			Severity: "medium",
			Confidence: "Not confirmed. The page answered 2xx to changed tokens, but it may do that for every " +
				"request. Set \"Text that shows the token was accepted\" and run the scan again.",
			InsertionPoint:  row.InsertionPoint,
			Method:          row.Method,
			URL:             firstNonEmpty(row.SentTo, row.EvidenceURL),
			Evidence:        "Forgeries not rejected: " + strings.Join(unconfirmed, "; "),
			DetectionMethod: "jwt_tool",
			IsGraphQLTarget: row.IsGraphQLTarget,
		})
	}

	// Nothing was sent, or nothing came back interesting. The token itself is still worth recording:
	// which algorithm and which issuer is what an operator needs before deciding what to try next.
	if len(findings) == 0 {
		alg, issuer := describeJWT(row.RawRequest)
		if alg == "" {
			return nil
		}
		evidence := "Token uses alg " + alg
		if issuer != "" {
			evidence += ", issued by " + issuer
		}
		evidence += ". " + jwtOfflineNotes(text)
		return []VectorFinding{{
			VectorID:       row.ID,
			Tool:           "jwt-tool",
			Kind:           "jwt-observed",
			Severity:       "info",
			Confidence:     "not a vulnerability: this is only what the token contains",
			InsertionPoint: row.InsertionPoint,
			Method:         row.Method,
			URL:            row.EvidenceURL,
			// THE WHOLE CAPTURED REQUEST, TOKEN AND ALL. It used to be stubbed to 6+4 characters,
			// which made the row useless: a JWT cannot be decoded, replayed or checked against an
			// issuer from its first six characters, and this finding exists precisely so the
			// operator has the token in front of them.
			Evidence:        evidence + row.RawRequest,
			DetectionMethod: "jwt_tool",
			InjectType:      alg,
			IsGraphQLTarget: row.IsGraphQLTarget,
		}}
	}

	_ = report
	return findings
}

// pphackResult is one line of pphack's -j output.
//
// The field names are pphack's own Go struct names rather than lower-case JSON keys, because it
// marshals its struct without tags. Measured on v0.1.4:
//
//	{"TargetURL":"http://host/?a=b","ScanURL":"http://host/?__proto__[x]=x","JSEvaluation":"1|2|3"}
//
// Guessing url/payload/gadget here would unmarshal to an empty struct, every result would fail the
// emptiness check below, and a vulnerable target would report clean.
type pphackResult struct {
	TargetURL    string `json:"TargetURL"`
	ScanURL      string `json:"ScanURL"`
	JSEvaluation string `json:"JSEvaluation"`
}

// pphackPageError is the line docker/pphack/Dockerfile makes pphack print for a page it could not load.
var pphackPageError = regexp.MustCompile(`\[page error\] \S+: (.+)`)

// pphackIncomplete says why a run looked at no page. pphack prints nothing for a clean page, so its
// error lines are the only difference between "nothing there" and "never looked".
func pphackIncomplete(stdout, report string) string {
	text := stripANSI(stdout)
	if match := pphackPageError.FindStringSubmatch(text); match != nil {
		return "Its browser could not load the page: " + strings.TrimSpace(match[1]) + ". Check that the " +
			"address opens and raise the timeout if the page is slow, then run it again."
	}
	if strings.Contains(text, "error starting browser") {
		return "Its browser did not start, so no page was loaded. Rebuild the pphack container and run " +
			"it again."
	}
	if _, fatal, ok := strings.Cut(text, "[FTL]"); ok {
		return "It gave up with this message: " + tailOf(fatal)
	}
	return ""
}

// parsePphackOutput reads the JSON pphack writes to stdout.
//
// A hit means the page's own JavaScript merged attacker input into Object.prototype, which pphack
// watched happen in a real browser rather than inferring it from a response body. That makes it a
// stronger signal than most scanners produce, but it is still a primitive rather than an impact:
// what the pollution reaches decides whether it is worth reporting.
func parsePphackOutput(stdout, report string, row vectorRow) []VectorFinding {
	source := stdout
	if strings.TrimSpace(report) != "" {
		source = report
	}

	var findings []VectorFinding
	seen := map[string]bool{}
	for _, line := range strings.Split(stripANSI(source), "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "{") {
			continue
		}
		var result pphackResult
		if err := json.Unmarshal([]byte(line), &result); err != nil {
			continue
		}
		if strings.TrimSpace(result.ScanURL) == "" || seen[result.ScanURL] {
			continue
		}
		seen[result.ScanURL] = true

		evidence := "Object.prototype was polluted by " + result.ScanURL
		if result.JSEvaluation != "" {
			evidence += " (the injected value " + result.JSEvaluation +
				" was readable back off the prototype)"
		}

		url := result.TargetURL
		if strings.TrimSpace(url) == "" {
			url = row.EvidenceURL
		}

		findings = append(findings, VectorFinding{
			VectorID: row.ID,
			Tool:     "pphack",
			Kind:     "client-side-prototype-pollution",
			Severity: "high",
			Confidence: "Confirmed in a browser. The impact depends on what the page does with the value, so " +
				"look for a script that uses it before you report this as XSS.",
			InsertionPoint:  row.InsertionPoint,
			Method:          "GET",
			URL:             url,
			Payload:         result.ScanURL,
			Evidence:        evidence,
			DetectionMethod: "pphack",
			InjectType:      result.JSEvaluation,
		})
	}
	return findings
}

// base64URLDecode decodes a JWT segment, which is base64url with the padding stripped.
func base64URLDecode(segment string) ([]byte, error) {
	if padding := len(segment) % 4; padding != 0 {
		segment += strings.Repeat("=", 4-padding)
	}
	return base64.URLEncoding.DecodeString(segment)
}
