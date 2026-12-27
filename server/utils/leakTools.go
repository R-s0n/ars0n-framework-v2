package utils

import (
	"time"
)

// Two sections, split by what they are FOR.
//
// Sensitive Data Leaks & Exposed Secrets is DISCOVERY: snallygaster looks for the files people leave
// behind, Mantra reads the JavaScript a target serves, and TruffleHog verifies whether a string that
// looks like a credential still works.
//
// Exposed Git Directories is what you do AFTERWARDS. git-dumper and GitTools rebuild a repository,
// which is only worth doing somewhere a repository actually is, so their config tab flags the .git
// directories snallygaster has already found.
//
// In both sections the targets are chosen by the operator, per tool, in the config modal. Nothing is
// derived automatically: these files sit wherever an application was deployed, so the operator
// pointing at a directory is the whole mechanism.

var snallygasterOptions = map[string]VectorOptionMeta{
	"endpoints": {Kind: "csv", Group: "Targets", Label: "URLs to scan",
		Placeholder: "https://example.com/app/", Help: "One folder per line. Only these folders are scanned, with about 189 requests each."},
	"tests": {Kind: "string", Group: "Scan", Label: "Run only these tests", Flag: "-t", Placeholder: "all",
		Help: "Names with commas between them."},
	"info": {Kind: "bool", Group: "Scan", Label: "Also run tests for information", Flag: "-i", Placeholder: "off"},
	"noisy": {Kind: "bool", Group: "Scan", Label: "Also report minor bugs", Flag: "-n", Placeholder: "off",
		Help: "These are not security problems."},
	"userAgent": {Kind: "string", Group: "Request", Label: "User agent", Flag: "--useragent"},
	"debug":     {Kind: "bool", Group: "Scan", Label: "Detailed output", Flag: "-d"},
}

var snallygasterOwned = map[string]string{
	"-p":        "Taken from the URL.",
	"--path":    "Taken from the URL.",
	"-j":        "The framework reads this format.",
	"--json":    "The framework reads this format.",
	"--nowww":   "Always on, so the scan stays on the host you chose.",
	"--nohttp":  "Taken from the URL.",
	"--nohttps": "Taken from the URL.",
}

var mantraOptions = map[string]VectorOptionMeta{
	"endpoints": {Kind: "csv", Group: "Targets", Label: "URLs to scan",
		Placeholder: "https://example.com/app.js", Help: "One per line. Only these URLs are scanned."},
	"threads":  {Kind: "int", Group: "Scan", Label: "Requests at the same time", Flag: "-t", Placeholder: "50"},
	"detailed": {Kind: "bool", Group: "Scan", Label: "Detailed output", Flag: "-d"},
	"extraPattern": {Kind: "string", Group: "Scan", Label: "Extra pattern", Flag: "-ep", Placeholder: "regex",
		Help: "Also reports text that matches this pattern."},
	"cookies": {Kind: "string", Group: "Request", Label: "Cookies", Flag: "-c", Placeholder: "name=value",
		Help: "Sent with every request."},
	"userAgent": {Kind: "string", Group: "Request", Label: "User agent", Flag: "-ua", Placeholder: "Mantra"},
}

var mantraOwned = map[string]string{
	"-s": "Would hide the findings.",
}

var truffleHogOptions = map[string]VectorOptionMeta{
	"endpoints": {Kind: "csv", Group: "Targets", Label: "URLs to scan",
		Placeholder: "https://example.com/app.js", Help: "One per line. Only these URLs are scanned."},
	"results": {Kind: "string", Group: "Scan", Label: "Results to report", Flag: "--results", Placeholder: "verified,unverified,unknown", Help: "Verified means that TruffleHog tried the secret and it works."},
	"noVerification": {Kind: "bool", Group: "Scan", Label: "Do not try the secrets", Flag: "--no-verification", Placeholder: "off",
		Help: "Otherwise TruffleHog sends each secret to the service it belongs to, to see if it works."},
	"concurrency": {Kind: "int", Group: "Scan", Label: "Files to scan at the same time", Flag: "--concurrency"},
	"filterUnverified": {Kind: "bool", Group: "Scan", Label: "Report fewer unverified results", Flag: "--filter-unverified", Placeholder: "off",
		Help: "Reports only the first one for each part of a file and type of secret."},
	"includeDetectors": {Kind: "string", Group: "Scan", Label: "Look only for these secrets", Flag: "--include-detectors", Placeholder: "all"},
	"excludeDetectors": {Kind: "string", Group: "Scan", Label: "Do not look for these secrets", Flag: "--exclude-detectors", Placeholder: "none"},
}

var truffleHogOwned = map[string]string{
	"--json":      "The framework reads this format.",
	"-j":          "The framework reads this format.",
	"--no-color":  "Always on, so the stored output stays readable.",
	"--no-update": "Always on, because the tool is updated together with the app.",
	"filesystem":  "The framework downloads the pages and scans the files.",
}

var gitDumperOptions = map[string]VectorOptionMeta{
	"endpoints": {Kind: "csv", Group: "Targets", Label: "Folders with an open .git",
		Placeholder: "https://example.com/app/", Help: "One per line. Enter the folder that contains .git."},
	"jobs":      {Kind: "int", Group: "Scan", Label: "Requests at the same time", Flag: "-j"},
	"retry":     {Kind: "int", Group: "Scan", Label: "Attempts", Flag: "-r", Help: "How often a file is tried."},
	"timeout":   {Kind: "int", Group: "Scan", Label: "Request timeout", Flag: "-t", Help: "In seconds."},
	"userAgent": {Kind: "string", Group: "Request", Label: "User agent", Flag: "-u"},
	"headers": {Kind: "string", Group: "Request", Label: "Headers", Flag: "-H", Repeatable: true, Placeholder: "Name=value",
		Help: "Sent with every request."},
	"proxy": {Kind: "string", Group: "Request", Label: "Proxy", Flag: "--proxy", Placeholder: "http://127.0.0.1:8080",
		Help: "Use an address the git-dumper container can reach."},
}

var gitDumperOwned = map[string]string{
	"URL": "Taken from the list of folders.",
	"DIR": "The framework reads the repository from here.",
}

var gitToolsOptions = map[string]VectorOptionMeta{
	"endpoints": {Kind: "csv", Group: "Targets", Label: "Folders with an open .git",
		Placeholder: "https://example.com/app/", Help: "One per line. Enter the folder that contains .git."},
	"extractCommits": {Kind: "bool", Group: "Scan", Label: "Restore the files of every commit", Placeholder: "off",
		Help: "Also finds secrets that were deleted later. Takes longer and needs more space."},
}

var gitToolsOwned = map[string]string{
	"gitdumper.sh": "Taken from the list of folders.",
	"extractor.sh": "Runs after the download.",
	"gitfinder.py": "The framework does not use it.",
}

func init() {
	registerVectorTools(
		VectorTool{
			Key: "snallygaster", Name: "snallygaster", Category: "sensitive-leak",
			Binary: "snallygaster", Container: "ars0n-framework-v2-snallygaster-1",
			Groups: []string{"Targets", "Scan", "Request"}, Options: snallygasterOptions, OwnedFlags: snallygasterOwned,
			InsertionPoints: VectorHTTPInsertionPoints,
			RowSource:       graphqlRowSource("snallygaster"),
			DedupeKey:       func(v VectorInput) string { return v.EvidenceURL },
			ScanUnit:        "endpoint",
			Compose:         ComposeSnallygaster,
			Parse:           parseSnallygasterOutput,
			// Measured at 189 requests and five seconds for one directory against a server that answers
			// immediately. A slow target multiplies the seconds, not the requests.
			Timeout:    10 * time.Minute,
			Limitation: "snallygaster looks in one folder for files that were left behind, such as .git, .env, backups and private keys. If it finds a .git folder, scan that folder in the exposed Git section.",
		},
		VectorTool{
			Key: "mantra", Name: "Mantra", Category: "sensitive-leak",
			Binary: "sh", Container: "ars0n-framework-v2-mantra-1",
			Groups: []string{"Targets", "Scan", "Request"}, Options: mantraOptions, OwnedFlags: mantraOwned,
			InsertionPoints: VectorHTTPInsertionPoints,
			RowSource:       graphqlRowSource("mantra"),
			DedupeKey:       func(v VectorInput) string { return v.EvidenceURL },
			ScanUnit:        "endpoint",
			Compose:         ComposeMantra,
			Parse:           parseMantraOutput,
			Incomplete:      leakIncomplete,
			Timeout:         15 * time.Minute,
			Limitation:      "Mantra looks for API keys and passwords in the pages and scripts you list. It only compares patterns, so check each result. TruffleHog can test if a key works.",
		},
		VectorTool{
			Key: "trufflehog", Name: "TruffleHog", Category: "sensitive-leak",
			Binary: "sh", Container: "ars0n-framework-v2-trufflehog-1",
			Groups: []string{"Targets", "Scan"}, Options: truffleHogOptions, OwnedFlags: truffleHogOwned,
			InsertionPoints: VectorHTTPInsertionPoints,
			RowSource:       graphqlRowSource("trufflehog"),
			DedupeKey:       func(v VectorInput) string { return v.EvidenceURL },
			ScanUnit:        "endpoint",
			UsesReportFile:  true,
			Compose:         ComposeTruffleHog,
			Parse:           parseTruffleHogOutput,
			Incomplete:      leakIncomplete,
			Timeout:         20 * time.Minute,
			Limitation:      "TruffleHog looks for secrets in the pages and scripts you list. It can try each one to see if it still works.",
		},

		VectorTool{
			Key: "git-dumper", Name: "git-dumper", Category: "exposed-git",
			// bash, not git-dumper: the command runs the dumper and then writes a manifest, because
			// git-dumper exits 0 whether it recovered a repository or found nothing and its real
			// output is a directory.
			Binary: "bash", Container: "ars0n-framework-v2-git-dumper-1",
			Groups: []string{"Targets", "Scan", "Request"}, Options: gitDumperOptions, OwnedFlags: gitDumperOwned,
			InsertionPoints: VectorHTTPInsertionPoints,
			RowSource:       graphqlRowSource("git-dumper"),
			DedupeKey:       func(v VectorInput) string { return v.EvidenceURL },
			ScanUnit:        "repository",
			Compose:         ComposeGitDumper,
			Parse:           parseGitDumperOutput,
			Incomplete:      leakIncomplete,
			UsesReportFile:  true,
			Timeout:         30 * time.Minute,
			Limitation:      "git-dumper downloads an open Git repository with its history and searches it for secrets, including deleted ones.",
		},
		VectorTool{
			Key: "gittools", Name: "GitTools", Category: "exposed-git",
			Binary: "bash", Container: "ars0n-framework-v2-gittools-1",
			Groups: []string{"Targets", "Scan"}, Options: gitToolsOptions, OwnedFlags: gitToolsOwned,
			InsertionPoints: VectorHTTPInsertionPoints,
			RowSource:       graphqlRowSource("gittools"),
			DedupeKey:       func(v VectorInput) string { return v.EvidenceURL },
			ScanUnit:        "repository",
			Compose:         ComposeGitTools,
			Parse:           parseGitToolsOutput,
			Incomplete:      leakIncomplete,
			UsesReportFile:  true,
			Timeout:         30 * time.Minute,
			Limitation:      "GitTools downloads an open Git repository. It can also restore the files of every commit into their own folder.",
		},
	)
	VectorCategories = append(VectorCategories, struct {
		Key  string `json:"key"`
		Name string `json:"name"`
	}{"sensitive-leak", "Sensitive Data Leaks & Exposed Secrets"},
		struct {
			Key  string `json:"key"`
			Name string `json:"name"`
		}{"exposed-git", "Exposed Git Directories"})
}
