package utils

import (
	"encoding/json"
	"regexp"
	"strconv"
	"strings"
)

// Reading what the sensitive data leak tools produced.
//
// snallygaster reports findings directly. The two git tools do not: their result is a directory on
// disk, so the composer writes a manifest afterwards and this reads that. In both cases the finding
// worth reporting is not "a repository was exposed" but what came out of it.

// snallygasterFinding is one entry of the JSON array. Captured verbatim from a real run:
//
//	[{"cause": "dotenv", "url": "http://leak.lab.test/app/.env", "misc": ""}]
type snallygasterFinding struct {
	Cause string `json:"cause"`
	URL   string `json:"url"`
	Misc  string `json:"misc"`
}

// parseSnallygasterOutput reads the -j JSON array.
//
// An empty array is a genuine clean result here, unlike graphql-cop: snallygaster ran its tests and
// none of them matched. It exits 1 with "Test <name> does not exist" if given a name it does not
// know, so a bad test list fails loudly rather than scanning nothing.
func parseSnallygasterOutput(stdout, report string, row vectorRow) []VectorFinding {
	source := strings.TrimSpace(stripANSI(stdout))
	start := strings.Index(source, "[")
	if start < 0 {
		return nil
	}

	var results []snallygasterFinding
	if err := json.Unmarshal([]byte(source[start:]), &results); err != nil {
		return nil
	}

	var findings []VectorFinding
	seen := map[string]bool{}
	for _, result := range results {
		key := result.Cause + "|" + result.URL
		if seen[key] {
			continue
		}
		seen[key] = true

		severity, meaning := snallygasterGrade(result.Cause)
		evidence := result.URL
		if strings.TrimSpace(result.Misc) != "" {
			evidence += " (" + result.Misc + ")"
		}

		findings = append(findings, VectorFinding{
			VectorID:        row.ID,
			Tool:            "snallygaster",
			Kind:            "leak-" + result.Cause,
			Severity:        severity,
			Confidence:      meaning,
			InsertionPoint:  row.InsertionPoint,
			Method:          "GET",
			URL:             result.URL,
			Evidence:        evidence,
			DetectionMethod: "snallygaster " + result.Cause,
			InjectType:      result.Cause,
			IsLeakTarget:    row.IsLeakTarget,
		})
	}
	return findings
}

// snallygasterGrade turns the test name into a severity and a sentence.
//
// These are genuinely different things and flattening them would be misleading: an exposed .git is a
// route to the whole source tree and its history, while a stray .DS_Store is a directory listing in
// disguise. The ones that hand over credentials outright are separated from the ones that only
// describe the application.
func snallygasterGrade(cause string) (severity, meaning string) {
	switch cause {
	case "git_dir", "svn_dir":
		return "high", "The Git or SVN folder is open, so the source code and its history can be downloaded. " +
			"Scan it with the exposed Git tools."
	case "dotenv", "privatekey", "sshkey", "filezilla_xml", "winscp_ini", "wsftp_ini", "sftp_config",
		"rails_database_yml", "symfony_databases_yml", "drupaldb", "magento_config", "composer":
		return "high", "This type of file usually contains passwords. Open it and check before you report it."
	case "coredump", "sql_dump", "backup_archive", "backupfiles", "drupal_backup_migrate", "duplicator":
		return "high", "A backup or a dump can be downloaded. It usually contains data."
	case "apache_server_status", "apache_server_info", "phpinfo", "djangodebug", "symfonydebug",
		"wpdebug", "elmah", "telescope", "postdebug", "openelasticsearch", "openmonit", "adminer":
		return "medium", "A debug or status page is open. It shows settings and often internal paths or tokens."
	case "ds_store", "thumbsdb", "desktopini", "idea", "deadjoe":
		return "low", "A file from an editor or operating system. It shows the names of other files."
	case "optionsbleed", "cgiecho", "phpunit_eval", "citrix_rce", "lfm_php", "ilias_defaultpw":
		return "critical", "This problem is known to be exploitable. Confirm it by hand."
	}
	return "medium", "This file should not be public."
}

// leakIncomplete spots a run that never got the page. The tools then exit 0 like after a page without
// secrets, or a server without a repository.
func leakIncomplete(stdout, report string) string {
	if manifestCount(splitManifest(report)["FILECOUNT"]) > 0 {
		return ""
	}
	reason := ""
	for _, line := range strings.Split(stripANSI(stdout), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "curl: ") || strings.HasPrefix(line, "requests.exceptions.") ||
			strings.Contains(line, "Unable to make a request") {
			reason = line
		}
	}
	if reason == "" && !strings.Contains(stdout, nothingDownloaded) {
		return ""
	}
	return strings.TrimSpace("The target did not answer. Check that it is up, then run it again. " + reason)
}

// parseGitDumperOutput and parseGitToolsOutput both read the manifest the composer wrote, because
// neither tool reports anything a parser can trust: both exit 0 whether they recovered a repository
// or found nothing, and their real output is a directory.
func parseGitDumperOutput(stdout, report string, row vectorRow) []VectorFinding {
	return parseGitManifest(stdout, report, row, "git-dumper")
}

func parseGitToolsOutput(stdout, report string, row vectorRow) []VectorFinding {
	return parseGitManifest(stdout, report, row, "gittools")
}

// parseGitManifest reads the sections the composer's manifest script writes.
//
// Success is FILECOUNT above zero, not the exit code. Measured: against a URL with no .git,
// git-dumper prints "responded with status code 404", exits 0, and leaves the output directory
// created and empty.
func parseGitManifest(stdout, report string, row vectorRow, tool string) []VectorFinding {
	sections := splitManifest(report)
	fileCount := manifestCount(sections["FILECOUNT"])

	if fileCount == 0 {
		// Nothing was recovered. Not a finding, and not an error either: most directories have no
		// repository in them, which is the expected case.
		return nil
	}

	files := sections["FILES"]
	commits := sections["COMMITS"]
	secrets := sections["SECRETS"]

	evidence := "Recovered " + strconv.Itoa(fileCount) + " files"
	if len(commits) > 0 {
		evidence += " across " + strconv.Itoa(len(commits)) + " commits"
	}
	evidence += " from " + gitURLFor(row.EvidenceURL) + "."
	if len(files) > 0 {
		// A readable lead-in only. The COMPLETE file list is on RawResponse below, because a
		// recovered repository is judged by what is in it and eight names out of four hundred
		// decide nothing.
		evidence += " Including: " + strings.Join(trimList(files, 8), ", ") + "."
	}

	severity := "high"
	confidence := "The repository was downloaded, so the source code and its history can be read."

	if _, reported := sections["OBJECTS"]; reported && len(commits) == 0 && manifestCount(sections["OBJECTS"]) == 0 {
		// Files came back but no git object did. If HEAD is a real one, .git is still exposed; if not,
		// the site answers every path with the same page and there is nothing here.
		head := strings.TrimSpace(strings.Join(sections["HEAD"], ""))
		if !gitHeadPattern.MatchString(head) {
			return nil
		}
		severity = "medium"
		confidence = "The .git folder is open, but no source code could be downloaded. Read .git/config by " +
			"hand, because it can contain a password."
	}

	// A credential in the history is the thing worth reporting, and it survives deletion: a secret
	// committed and then removed in a later commit is still in the object store, so the manifest
	// greps every blob rather than the checked-out tree.
	if len(secrets) > 0 {
		severity = "critical"
		confidence = "The repository was downloaded, and its history contains text that looks like passwords " +
			"or keys. Check if they still work, also the deleted ones."
		// EVERY ONE OF THEM, not the first six. These lines are the finding: each is a candidate
		// credential recovered from the target's own object store, and one that was cut off the end
		// of the list cannot be checked, rotated or reported. The cap was six, so a repository with
		// forty secrets in its history reported six of them and gave no way to reach the other 34.
		evidence += " Possible credentials: " + strings.Join(secrets, " | ")
	}

	findings := []VectorFinding{{
		VectorID:        row.ID,
		Tool:            tool,
		Kind:            "exposed-git-repository",
		Severity:        severity,
		Confidence:      confidence,
		InsertionPoint:  row.InsertionPoint,
		Method:          "GET",
		URL:             gitURLFor(row.EvidenceURL),
		Evidence:        evidence,
		DetectionMethod: tool,
		// THE WHOLE MANIFEST: every recovered filename, every commit and every candidate credential
		// the object-store grep found. It used to hold the commit list alone, so the file tree and
		// the secrets existed only in the trimmed one-line evidence above and nowhere else.
		RawResponse:  report,
		IsLeakTarget: row.IsLeakTarget,
	}}
	return findings
}

// gitHeadPattern is what .git/HEAD holds in every real repository: a branch or a commit hash.
var gitHeadPattern = regexp.MustCompile(`^(ref: refs/|[0-9a-f]{40}([0-9a-f]{24})?$)`)

func manifestCount(lines []string) int {
	fields := strings.Fields(strings.Join(lines, " "))
	if len(fields) == 0 {
		return 0
	}
	n, _ := strconv.Atoi(fields[0])
	return n
}

// splitManifest reads the "## NAME" sections the manifest script emits.
func splitManifest(report string) map[string][]string {
	out := map[string][]string{}
	current := ""
	for _, line := range strings.Split(report, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "## ") {
			current = strings.TrimSpace(strings.TrimPrefix(trimmed, "## "))
			continue
		}
		if current == "" || trimmed == "" {
			continue
		}
		out[current] = append(out[current], trimmed)
	}
	return out
}

func trimList(values []string, limit int) []string {
	if len(values) <= limit {
		return values
	}
	out := append([]string{}, values[:limit]...)
	return append(out, "and "+strconv.Itoa(len(values)-limit)+" more")
}

// parseMantraOutput reads Mantra's stdout.
//
// There is no machine-readable format, so this matches the lines it prints. Colour codes are stripped
// first, because Mantra writes them unconditionally and they otherwise land in the middle of the
// evidence. A hit looks like:
//
//	[+] https://target/app.js [ api_key = "AIza..." ]
//
// and a failure like:
//
//	[-] Unable to make a request for https://target/app.js
func parseMantraOutput(stdout, report string, row vectorRow) []VectorFinding {
	var findings []VectorFinding
	seen := map[string]bool{}

	for _, line := range strings.Split(stripANSI(stdout), "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "[+]") {
			continue
		}
		body := strings.TrimSpace(strings.TrimPrefix(line, "[+]"))
		if body == "" || seen[body] {
			continue
		}
		seen[body] = true

		findings = append(findings, VectorFinding{
			VectorID: row.ID,
			Tool:     "mantra",
			Kind:     "hardcoded-secret",
			Severity: "medium",
			Confidence: "The text looks like a key or password. Scan the same URL with TruffleHog to see if it " +
				"works.",
			InsertionPoint:  row.InsertionPoint,
			Method:          "GET",
			URL:             row.EvidenceURL,
			Evidence:        body,
			DetectionMethod: "mantra",
			IsGraphQLTarget: row.IsGraphQLTarget,
		})
	}

	return findings
}

// truffleHogResult is one line of TruffleHog's --json output. Only the fields that are read are
// declared, because the structure is large and version dependent.
type truffleHogResult struct {
	DetectorName   string `json:"DetectorName"`
	DetectorType   any    `json:"DetectorType"`
	Verified       bool   `json:"Verified"`
	Raw            string `json:"Raw"`
	Redacted       string `json:"Redacted"`
	ExtraData      any    `json:"ExtraData"`
	SourceMetadata any    `json:"SourceMetadata"`
}

// parseTruffleHogOutput reads the JSON lines TruffleHog writes.
//
// The distinction that matters is Verified. A verified result means TruffleHog took the credential
// and used it successfully against the provider, which is a different class of finding from a string
// that merely matched a detector. Measured: its detectors also PARSE what they match, so a random
// blob between PEM markers is not reported while a real key is, which is why silence here is
// meaningful rather than a failure.
func parseTruffleHogOutput(stdout, report string, row vectorRow) []VectorFinding {
	source := report
	if strings.TrimSpace(source) == "" {
		source = stdout
	}

	var findings []VectorFinding
	seen := map[string]bool{}
	for _, line := range strings.Split(source, "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "{") {
			continue
		}
		var result truffleHogResult
		if err := json.Unmarshal([]byte(line), &result); err != nil {
			continue
		}
		if result.DetectorName == "" {
			continue
		}

		// THE CREDENTIAL ITSELF, VERBATIM. TruffleHog's Raw field is the secret it found leaked on
		// the target, and that secret IS the finding: it is what proves the leak, what the program
		// needs in order to rotate it, and what an operator has to paste into a report. This used to
		// prefer TruffleHog's own Redacted string and fall back to a 6+4 character stub, which threw
		// away the only thing the scan was run to get. Redacted is used only when there is no Raw.
		shown := result.Raw
		if strings.TrimSpace(shown) == "" {
			shown = result.Redacted
		}
		key := result.DetectorName + "|" + shown
		if seen[key] {
			continue
		}
		seen[key] = true

		severity, confidence := "medium", "This looks like a real secret, but it was not "+
			"possible to check if it works. Check it by hand."
		if result.Verified {
			severity = "critical"
			confidence = "Verified: TruffleHog tried this secret and it works."
		}

		findings = append(findings, VectorFinding{
			VectorID:        row.ID,
			Tool:            "trufflehog",
			Kind:            "exposed-credential",
			Severity:        severity,
			Confidence:      confidence,
			InsertionPoint:  row.InsertionPoint,
			Method:          "GET",
			URL:             row.EvidenceURL,
			Evidence:        result.DetectorName + ": " + shown,
			DetectionMethod: "trufflehog " + result.DetectorName,
			InjectType:      result.DetectorName,
			IsGraphQLTarget: row.IsGraphQLTarget,
		})
	}
	return findings
}
