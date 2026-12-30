package utils

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

// ClientCatalog mirrors server/docs/_data/client-catalog.json, embedded into the server binary
// so the server is the single source of truth for workflow lessons, dependencies, and steps.
type ClientCatalog struct {
	Workflows   []CatalogWorkflow   `json:"workflows"`
	Placements  []CatalogPlacement  `json:"placements"`
	AttackTools []CatalogAttackTool `json:"attack_tools"`
}

type CatalogWorkflow struct {
	Workflow string           `json:"workflow"`
	Sections []CatalogSection `json:"sections"`
}

const (
	LessonCategoryRecon       = "recon"
	LessonCategoryEnumeration = "enumeration"
	LessonCategoryTesting     = "testing"
)

// LessonCategoryOrder is the canonical display and rollup order for workflow categories.
var LessonCategoryOrder = []string{
	LessonCategoryRecon,
	LessonCategoryEnumeration,
	LessonCategoryTesting,
}

// ValidLessonCategory reports whether cat is one of recon, enumeration, or testing.
func ValidLessonCategory(cat string) bool {
	switch cat {
	case LessonCategoryRecon, LessonCategoryEnumeration, LessonCategoryTesting:
		return true
	default:
		return false
	}
}

// DefaultCategoryForBase returns the default category for a manual or custom step when none is set.
func DefaultCategoryForBase(base string) string {
	if strings.EqualFold(strings.TrimSpace(base), "url") {
		return LessonCategoryEnumeration
	}
	return LessonCategoryRecon
}

type CatalogSection struct {
	ID       string   `json:"id"`
	Title    string   `json:"title"`
	Category string   `json:"category"`
	Also     []string `json:"also,omitempty"`
	Parent   *string  `json:"parent"`
	Needs    *string  `json:"needs"`
	Gives    *string  `json:"gives"`
	Kind     string   `json:"kind"`
	Summary  string   `json:"summary"`
	Inputs   []string `json:"inputs"`
	HelpKey  string   `json:"helpKey"`
}

type CatalogPlacement struct {
	ID       string  `json:"id"`
	Tool     *string `json:"tool"`
	Workflow string  `json:"workflow"`
	Section  string  `json:"section"`
	Kind     string  `json:"kind"`
}

type CatalogAttackTool struct {
	Key      string `json:"key"`
	Section  string `json:"section"`
	Category string `json:"category"`
}

// LessonStepDef defines one counted step inside a built-in workflow lesson.
// Type is one of "scan", "auto", or "hand".
type LessonStepDef struct {
	Key            string   // e.g. "company/network-ranges/amass-intel"
	Workflow       string   // "company" | "wildcard" | "url"
	Section        string   // e.g. "network-ranges"
	ToolKey        string   // client tool/card key (used for tool_preferences and off_tools)
	Type           string   // "scan" | "auto" | "hand"
	ScanKinds      []string // scanKinds.go keys that prove completion
	AutoKind       string   // server auto-consolidate proof identifier
	WildcardRound  int      // 1, 2, or 3 for wildcard consolidate/httpx rounds
	VectorTool     string   // vector_scans.tool for the 12 URL attack lessons
	VectorCategory string   // vector_scans.category for the 12 URL attack lessons
	ManualCrawl    bool     // true for url/starting-point/manual-crawl (crawl session >=1 req OR mark)
	RequestReplay  bool     // true for url/starting-point/replay-requests (a saved request was sent OR mark)
	BuiltFlowRun   bool     // true for url/request-flows/flow-builder (a built flow sent a request OR mark)
	AllowsUserDone bool     // true only when the user may mark state="done" via PUT /progress/marks
	Required       bool     // true when everything after this step works on its result, so it can't be skipped
}

// LessonNestedDef describes a built-in section whose lesson is a nested target workflow.
type LessonNestedDef struct {
	Workflow  string
	Section   string
	StepKey   string // "<workflow>/<section>", used for per-item leave-out marks
	ChildType string // "Wildcard" | "URL"
}

var (
	catalogOnce   sync.Once
	catalogCached *ClientCatalog
	catalogErr    error
)

// LoadClientCatalog reads and parses docs/_data/client-catalog.json from the embedded docs FS,
// falling back to the repository path on disk when running unit tests outside main().
func LoadClientCatalog() (*ClientCatalog, error) {
	// If SetDocsFS installed an FS after an earlier fallback/failure, prefer reading directly.
	fsys, _, _, _, _, _, _ := docsSnapshot()
	if fsys != nil {
		if raw, err := fs.ReadFile(fsys, "_data/client-catalog.json"); err == nil {
			var cat ClientCatalog
			if jerr := json.Unmarshal(raw, &cat); jerr == nil && len(cat.Workflows) > 0 {
				return &cat, nil
			}
		}
	}
	catalogOnce.Do(func() {
		candidates := []string{
			filepath.Join("docs", "_data", "client-catalog.json"),
			filepath.Join("..", "docs", "_data", "client-catalog.json"),
			filepath.Join("server", "docs", "_data", "client-catalog.json"),
		}
		for _, p := range candidates {
			raw, err := os.ReadFile(p)
			if err != nil {
				continue
			}
			var cat ClientCatalog
			if jerr := json.Unmarshal(raw, &cat); jerr != nil {
				catalogErr = fmt.Errorf("parse %s: %w", p, jerr)
				return
			}
			catalogCached = &cat
			return
		}
		catalogErr = fmt.Errorf("client-catalog.json not found in embedded docs or disk")
	})
	if catalogCached == nil {
		return nil, catalogErr
	}
	return catalogCached, nil
}

// ResetClientCatalogCacheForTests clears the cached disk catalog (tests only).
func ResetClientCatalogCacheForTests() {
	catalogOnce = sync.Once{}
	catalogCached = nil
	catalogErr = nil
}

// BuiltinNestedSections lists the three built-in sections that contain a nested child workflow.
var BuiltinNestedSections = map[string]LessonNestedDef{
	"company/url-workflow":      {Workflow: "company", Section: "url-workflow", StepKey: "company/url-workflow", ChildType: "URL"},
	"company/wildcard-workflow": {Workflow: "company", Section: "wildcard-workflow", StepKey: "company/wildcard-workflow", ChildType: "Wildcard"},
	"wildcard/url-workflow":     {Workflow: "wildcard", Section: "url-workflow", StepKey: "wildcard/url-workflow", ChildType: "URL"},
}

func lessonScanStep(wf, sec, slug, toolKey string, kinds ...string) LessonStepDef {
	return LessonStepDef{
		Key:       wf + "/" + sec + "/" + slug,
		Workflow:  wf,
		Section:   sec,
		ToolKey:   toolKey,
		Type:      "scan",
		ScanKinds: kinds,
	}
}

func lessonHandStep(wf, sec, slug, toolKey string) LessonStepDef {
	return LessonStepDef{
		Key:            wf + "/" + sec + "/" + slug,
		Workflow:       wf,
		Section:        sec,
		ToolKey:        toolKey,
		Type:           "hand",
		AllowsUserDone: true,
	}
}

func lessonAutoStep(wf, sec, slug, toolKey, autoKind string, round int) LessonStepDef {
	return LessonStepDef{
		Key:           wf + "/" + sec + "/" + slug,
		Workflow:      wf,
		Section:       sec,
		ToolKey:       toolKey,
		Type:          "auto",
		AutoKind:      autoKind,
		WildcardRound: round,
	}
}

// requiredStep marks a step that can't be skipped.
func requiredStep(sd LessonStepDef) LessonStepDef {
	sd.Required = true
	return sd
}

func lessonVectorStep(sec, toolKey string) LessonStepDef {
	return LessonStepDef{
		Key:            "url/" + sec + "/" + toolKey,
		Workflow:       "url",
		Section:        sec,
		ToolKey:        toolKey,
		Type:           "scan",
		ScanKinds:      []string{"vector_scan"},
		VectorTool:     toolKey,
		VectorCategory: sec,
	}
}

// BuiltinLessonSteps is the ordered step table for every non-nested built-in lesson,
// keyed by "<workflow>/<section>". Every tool in BUILD.md section 4 is represented here.
var BuiltinLessonSteps = map[string][]LessonStepDef{
	// ---- Company workflow (11 lessons; 2 nested + 9 step lessons) ----
	"company/network-ranges": {
		lessonScanStep("company", "network-ranges", "amass-intel", "amass-intel", "amass_intel"),
		lessonScanStep("company", "network-ranges", "metabigor-company", "metabigor-company", "metabigor_company"),
		lessonAutoStep("company", "network-ranges", "consolidate", "consolidate-network-ranges", "consolidate_network_ranges", 0),
	},
	"company/live-web-servers": {
		lessonScanStep("company", "live-web-servers", "ip-port", "ip-port", "ip_port_scan"),
		lessonScanStep("company", "live-web-servers", "company-metadata", "company-metadata", "company_metadata"),
	},
	"company/root-domains-no-key": {
		lessonHandStep("company", "root-domains-no-key", "google-dorking", "google-dorking"),
		lessonScanStep("company", "root-domains-no-key", "ctl-company", "ctl-company", "ctl_company"),
		lessonHandStep("company", "root-domains-no-key", "reverse-whois", "reverse-whois"),
	},
	"company/root-domains-api-key": {
		lessonScanStep("company", "root-domains-api-key", "securitytrails-company", "securitytrails-company", "securitytrails_company"),
		lessonScanStep("company", "root-domains-api-key", "github-recon", "github-recon", "github_recon"),
		lessonScanStep("company", "root-domains-api-key", "shodan-company", "shodan-company", "shodan_company"),
		lessonScanStep("company", "root-domains-api-key", "censys-company", "censys-company", "censys_company"),
	},
	"company/consolidate-root-domains": {
		requiredStep(lessonAutoStep("company", "consolidate-root-domains", "consolidate", "consolidate-company-domains", "consolidate_company_domains", 0)),
		lessonScanStep("company", "consolidate-root-domains", "investigate", "investigate", "investigate"),
	},
	"company/cloud-assets-dns": {
		lessonScanStep("company", "cloud-assets-dns", "amass-enum-company", "amass-enum-company", "amass_enum_company"),
		lessonScanStep("company", "cloud-assets-dns", "dnsx-company", "dnsx-company", "dnsx_company"),
	},
	"company/cloud-assets-brute-force": {
		lessonScanStep("company", "cloud-assets-brute-force", "cloud-enum", "cloud-enum", "cloud_enum"),
		lessonScanStep("company", "cloud-assets-brute-force", "katana-company", "katana-company", "katana_company"),
	},
	"company/attack-surface": {
		lessonAutoStep("company", "attack-surface", "consolidate", "consolidate-attack-surface", "consolidate_attack_surface", 0),
		lessonScanStep("company", "attack-surface", "investigate-fqdns", "investigate-fqdns", "investigate_fqdns"),
	},
	"company/nuclei": {
		lessonScanStep("company", "nuclei", "nuclei", "nuclei", "nuclei"),
	},

	// ---- Wildcard workflow (10 lessons; 1 nested + 9 step lessons) ----
	"wildcard/active-enumeration": {
		lessonScanStep("wildcard", "active-enumeration", "amass", "amass", "amass"),
	},
	"wildcard/subdomain-scraping": {
		lessonScanStep("wildcard", "subdomain-scraping", "sublist3r", "sublist3r", "sublist3r"),
		lessonScanStep("wildcard", "subdomain-scraping", "assetfinder", "assetfinder", "assetfinder"),
		lessonScanStep("wildcard", "subdomain-scraping", "gau", "gau", "gau"),
		lessonScanStep("wildcard", "subdomain-scraping", "ctl", "ctl", "ctl"),
		lessonScanStep("wildcard", "subdomain-scraping", "subfinder", "subfinder", "subfinder"),
	},
	"wildcard/consolidate-round-1": {
		lessonAutoStep("wildcard", "consolidate-round-1", "consolidate", "consolidate", "consolidate_subdomains", 1),
		{Key: "wildcard/consolidate-round-1/httpx", Workflow: "wildcard", Section: "consolidate-round-1", ToolKey: "httpx", Type: "scan", ScanKinds: []string{"httpx"}, WildcardRound: 1},
	},
	"wildcard/brute-force": {
		lessonScanStep("wildcard", "brute-force", "shuffledns", "shuffledns", "shuffledns"),
		lessonScanStep("wildcard", "brute-force", "cewl", "cewl", "cewl", "shufflednscustom"),
	},
	"wildcard/consolidate-round-2": {
		lessonAutoStep("wildcard", "consolidate-round-2", "consolidate", "consolidate", "consolidate_subdomains", 2),
		{Key: "wildcard/consolidate-round-2/httpx", Workflow: "wildcard", Section: "consolidate-round-2", ToolKey: "httpx", Type: "scan", ScanKinds: []string{"httpx"}, WildcardRound: 2},
	},
	"wildcard/javascript-discovery": {
		lessonScanStep("wildcard", "javascript-discovery", "gospider", "gospider", "gospider"),
		lessonScanStep("wildcard", "javascript-discovery", "subdomainizer", "subdomainizer", "subdomainizer"),
	},
	"wildcard/consolidate-round-3": {
		lessonAutoStep("wildcard", "consolidate-round-3", "consolidate", "consolidate", "consolidate_subdomains", 3),
		{Key: "wildcard/consolidate-round-3/httpx", Workflow: "wildcard", Section: "consolidate-round-3", ToolKey: "httpx", Type: "scan", ScanKinds: []string{"httpx"}, WildcardRound: 3},
	},
	"wildcard/decision-point": {
		lessonScanStep("wildcard", "decision-point", "metadata", "metadata", "metadata"),
	},
	"wildcard/nuclei": {
		lessonScanStep("wildcard", "nuclei", "nuclei", "nuclei", "nuclei"),
	},

	// ---- URL workflow (24 lessons) ----
	"url/starting-point": {
		{
			Key:            "url/starting-point/manual-crawl",
			Workflow:       "url",
			Section:        "starting-point",
			ToolKey:        "manual-crawl",
			Type:           "hand",
			ManualCrawl:    true,
			AllowsUserDone: true,
		},
		{
			Key:            "url/starting-point/replay-requests",
			Workflow:       "url",
			Section:        "starting-point",
			ToolKey:        "replay-requests",
			Type:           "hand",
			RequestReplay:  true,
			AllowsUserDone: true,
		},
		lessonScanStep("url", "starting-point", "waf-probe", "waf-probe", "waf_probe", "waf_probe_run"),
	},
	"url/request-flows": {
		lessonScanStep("url", "request-flows", "flow-detection", "flow-detection", "flow_detection"),
		{
			Key:            "url/request-flows/flow-builder",
			Workflow:       "url",
			Section:        "request-flows",
			ToolKey:        "flow-builder",
			Type:           "hand",
			BuiltFlowRun:   true,
			AllowsUserDone: true,
		},
	},
	"url/authentication": {
		lessonHandStep("url", "authentication", "authentication", "authentication"),
	},
	"url/authorization": {
		lessonHandStep("url", "authorization", "client-identity-patterns", "client-identity-patterns"),
		lessonHandStep("url", "authorization", "policy-access", "policy-access"),
		lessonHandStep("url", "authorization", "role-access", "role-access"),
		lessonHandStep("url", "authorization", "discretionary-access", "discretionary-access"),
	},
	"url/archive-js-mining": {
		lessonScanStep("url", "archive-js-mining", "waybackurls", "waybackurls", "waybackurls"),
		lessonScanStep("url", "archive-js-mining", "linkfinder-url", "linkfinder-url", "linkfinder_url"),
		lessonScanStep("url", "archive-js-mining", "gau-url", "gau-url", "gau_url"),
	},
	"url/live-crawling": {
		lessonScanStep("url", "live-crawling", "katana-url", "katana-url", "katana_url"),
		lessonScanStep("url", "live-crawling", "gospider-url", "gospider-url", "gospider_url"),
	},
	"url/endpoints": {
		{
			Key:       "url/endpoints/consolidate",
			Workflow:  "url",
			Section:   "endpoints",
			ToolKey:   "consolidate-endpoints",
			Type:      "auto",
			ScanKinds: []string{"endpoint_consolidation"},
			AutoKind:  "endpoint_consolidation",
		},
		lessonScanStep("url", "endpoints", "endpoint-scan", "endpoint-scan", "endpoint_scan"),
	},
	"url/hidden-vectors-chunking": {
		lessonScanStep("url", "hidden-vectors-chunking", "arjun", "arjun", "arjun"),
		lessonScanStep("url", "hidden-vectors-chunking", "x8", "x8", "x8"),
	},
	"url/hidden-vectors-brute-force": {
		lessonScanStep("url", "hidden-vectors-brute-force", "ffuf", "ffuf", "fuzz_run", "ffuf_url", "ffuf"),
	},
	"url/access-bypass": {
		lessonVectorStep("access-bypass", "nomore403"),
		lessonVectorStep("access-bypass", "forbidden"),
	},
	"url/graphql": {
		lessonVectorStep("graphql", "graphql-cop"),
		lessonVectorStep("graphql", "clairvoyance"),
		lessonVectorStep("graphql", "graphw00f"),
	},
	"url/sensitive-leak": {
		lessonVectorStep("sensitive-leak", "snallygaster"),
		lessonVectorStep("sensitive-leak", "mantra"),
		lessonVectorStep("sensitive-leak", "trufflehog"),
	},
	"url/exposed-git": {
		lessonVectorStep("exposed-git", "git-dumper"),
		lessonVectorStep("exposed-git", "gittools"),
	},
	"url/attack-vectors": {
		lessonAutoStep("url", "attack-vectors", "consolidate", "consolidate-attack-vectors", "consolidate_attack_vectors", 0),
		lessonScanStep("url", "attack-vectors", "reflection-probe", "reflection-probe", "reflection_probe"),
		lessonScanStep("url", "attack-vectors", "triage", "triage", "triage_run"),
	},
	"url/xss": {
		lessonVectorStep("xss", "dalfox"),
		lessonVectorStep("xss", "domdig"),
		lessonVectorStep("xss", "xssfuzz"),
	},
	"url/sqli": {
		lessonVectorStep("sqli", "sqlmap"),
		lessonVectorStep("sqli", "ghauri"),
		lessonVectorStep("sqli", "sqlidetector"),
	},
	"url/cmdi": {
		lessonVectorStep("cmdi", "commix"),
		lessonVectorStep("cmdi", "sstimap"),
		lessonVectorStep("cmdi", "tinja"),
	},
	"url/lfi": {
		lessonVectorStep("lfi", "lfimap"),
		lessonVectorStep("lfi", "lfihunt"),
	},
	"url/redirect-ssrf": {
		lessonVectorStep("redirect-ssrf", "recollapse"),
		lessonVectorStep("redirect-ssrf", "nuclei-dast"),
		lessonVectorStep("redirect-ssrf", "ssrfmap"),
	},
	"url/cache": {
		lessonVectorStep("cache", "wcvs"),
		lessonVectorStep("cache", "cacheboom"),
	},
	"url/smuggling": {
		lessonVectorStep("smuggling", "smugglex"),
		lessonVectorStep("smuggling", "http2smugl"),
	},
	"url/misc": {
		lessonVectorStep("misc", "upload-bypass"),
		lessonVectorStep("misc", "jwt-tool"),
		lessonVectorStep("misc", "pphack"),
	},
	"url/threat-modeling": {
		lessonHandStep("url", "threat-modeling", "stride", "stride"),
	},
	"url/threat-model-results": {
		lessonHandStep("url", "threat-model-results", "review", "threat-model-results"),
	},
}

var lessonStepByKey map[string]LessonStepDef

func init() {
	lessonStepByKey = make(map[string]LessonStepDef, 128)
	for _, list := range BuiltinLessonSteps {
		for _, step := range list {
			lessonStepByKey[step.Key] = step
		}
	}
}

// LessonStepsFor returns the ordered steps for a built-in workflow section.
func LessonStepsFor(workflow, section string) []LessonStepDef {
	key := strings.ToLower(strings.TrimSpace(workflow)) + "/" + strings.TrimSpace(section)
	return BuiltinLessonSteps[key]
}

// LookupLessonStep resolves one built-in step definition by its full step_key.
func LookupLessonStep(stepKey string) (LessonStepDef, bool) {
	s, ok := lessonStepByKey[strings.TrimSpace(stepKey)]
	return s, ok
}

// LookupNestedSection returns the built-in nested section definition for "<workflow>/<section>".
func LookupNestedSection(stepKey string) (LessonNestedDef, bool) {
	n, ok := BuiltinNestedSections[strings.TrimSpace(stepKey)]
	return n, ok
}

// MarkItemHash returns "" for empty items and the lowercase SHA-256 hex digest for non-empty items
// so 2048-character (even multibyte) items always fit well within Postgres B-tree index limits.
func MarkItemHash(item string) string {
	if item == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(item))
	return hex.EncodeToString(sum[:])
}

// NormalizeNestedItemKey normalizes a found child target name the same way scopeTargetChildren.go does.
func NormalizeNestedItemKey(childType, raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	if strings.EqualFold(childType, "URL") {
		return normalizeURLMatchKey(raw)
	}
	if norm, ok := normalizeChildValue("Wildcard", raw); ok {
		return strings.ToLower(norm)
	}
	return strings.ToLower(raw)
}
