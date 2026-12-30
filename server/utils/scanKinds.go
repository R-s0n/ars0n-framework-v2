package utils

import (
	"context"
	"fmt"
	"net/http"
	"sort"
	"strings"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// ScanCancelStyle describes how POST /scans/{tool}/{scan_id}/cancel stops a run.
type ScanCancelStyle int

const (
	// CancelFlip: the generic path. Flip the row to 'cancelled' (guarded), cancel the run
	// context, kill tagged processes.
	CancelFlip ScanCancelStyle = iota
	// CancelAdapter: a cooperative kind that keeps its own flag/wording. The generic route calls Adapter.
	CancelAdapter
	// CancelNone: listed in Activity, cannot be cancelled. NoCancelReason says why.
	CancelNone
)

// CancelStops is the UI's "stops {when}" declaration (A8 Cancel confirm).
type CancelStops int

const (
	StopsNow CancelStops = iota
	StopsAfterCurrentTarget
	StopsAfterCurrentStep
)

func (s CancelStops) String() string {
	switch s {
	case StopsAfterCurrentTarget:
		return "after the current target"
	case StopsAfterCurrentStep:
		return "after the current step"
	default:
		return "now"
	}
}

// Reach is the tool's declared reach level (R3).
type Reach int

const (
	ReachNone Reach = iota
	ReachThirdPartyOnly
	ReachActive
	ReachIntrusive
)

func (r Reach) String() string {
	switch r {
	case ReachThirdPartyOnly:
		return "third_party_only"
	case ReachActive:
		return "active"
	case ReachIntrusive:
		return "intrusive"
	default:
		return "none"
	}
}

// StartRoute declares an HTTP route whose 2xx response starts a run of a ScanKind.
type StartRoute struct {
	Template string
	Method   string
	Handler  http.HandlerFunc
	IDField  string // JSON key of the run id in the 2xx answer; "" falls back to standard keys
}

// ProgressExprs holds optional SQL expressions for tables that already store progress counters.
// Empty fields fall back to the progress_* columns added by migration 0008.
type ProgressExprs struct {
	Done  string
	Total string
	Label string
	Item  string
}

// ActivityRow is passed to ScanKind.SectionFor to compute a dynamic placement slug.
type ActivityRow struct {
	Kind            string
	ScopeTargetType string
	Meta            map[string]interface{}
}

// RunnerRef identifies a Go runner function audited by source tests in 4.5.
type RunnerRef struct {
	File    string
	Func    string
	HasLoop bool
	IDVar   string // defaults to "scanID"
}

// ScanKind is one run type: one run table and one runner, keyed by the MCP run_scan vocabulary.
type ScanKind struct {
	Key        string
	Aliases    []string
	Tool       string
	Label      string
	Workflow   string // "wildcard" | "company" | "url" | "global"
	Section    string // default placement "<workflow>/<section slug>"; "" = computed
	Placements []string
	SectionFor func(row ActivityRow) string

	Table           string
	IDColumn        string // "" means "scan_id"
	StatusColumn    string // "" means "status"
	ErrorColumn     string // "" means "error"
	TargetColumn    string // "" means "scope_target_id"
	StartedAtColumn string // "" means "created_at"
	AutoScanColumn  string // "auto_scan_session_id" where the table has it

	RawStatusExpr       string // SQL text for a status the column does not say on its own, "" means the column
	ErrorExpr           string // SQL text shown with that status, "" means the error column
	CancelRequestedExpr string // SQL boolean, default "FALSE"
	Progress            ProgressExprs
	ProgressUnit        string
	TotalKnown          bool
	ResultCountExpr     string
	ResultNoun          string

	Containers []string
	UsesImage  bool
	InProcess  bool
	Reach      Reach

	Cancel         ScanCancelStyle
	Adapter        func(ctx context.Context, runID string, opts CancelOptions) (CancelResult, error)
	NoCancelReason string
	Stops          CancelStops
	OnCancel       string // "discard" | "salvage" | "keep"
	Deletable      bool
	Children       []string
	MemoryOnly     bool
	Aggregate      bool
	StartRoutes    []StartRoute
	Runners        []RunnerRef
}

func (k ScanKind) idCol() string {
	if k.IDColumn != "" {
		return k.IDColumn
	}
	return "scan_id"
}

func (k ScanKind) statusCol() string {
	if k.StatusColumn != "" {
		return k.StatusColumn
	}
	return "status"
}

func (k ScanKind) rawStatusSQL() string {
	if k.RawStatusExpr != "" {
		return k.RawStatusExpr
	}
	return "t." + k.statusCol() + "::text"
}

func (k ScanKind) errorSQL() string {
	if k.ErrorExpr != "" {
		return k.ErrorExpr
	}
	return "t." + k.errorCol()
}

func (k ScanKind) errorCol() string {
	if k.ErrorColumn != "" {
		return k.ErrorColumn
	}
	return "error"
}

func (k ScanKind) targetCol() string {
	if k.TargetColumn != "" {
		return k.TargetColumn
	}
	return "scope_target_id"
}

func (k ScanKind) startedAtCol() string {
	if k.StartedAtColumn != "" {
		return k.StartedAtColumn
	}
	return "created_at"
}

func (k ScanKind) cancelRequestedSQL() string {
	if k.CancelRequestedExpr != "" {
		return k.CancelRequestedExpr
	}
	return "FALSE"
}

// CancelResultsWord returns the UI's cancel.results word ("discarded" or "kept").
func (k ScanKind) CancelResultsWord() string {
	if k.OnCancel == "discard" {
		return "discarded"
	}
	return "kept"
}

// Exported accessors for package main (e.g. startup sweep in database.go).
func (k ScanKind) StatusColName() string { return k.statusCol() }
func (k ScanKind) ErrorColName() string  { return k.errorCol() }
func (k ScanKind) IDColName() string     { return k.idCol() }
func (k ScanKind) TargetColName() string { return k.targetCol() }

const resultLineCountExpr = `CASE WHEN NULLIF(BTRIM(COALESCE(t.result, '')), '') IS NULL THEN 0 ELSE cardinality(regexp_split_to_array(BTRIM(t.result), E'\r?\n+')) END`

var vectorScanStartRoutes = func() []StartRoute {
	cats := []string{
		"xss", "sqli", "cmdi", "redirect-ssrf", "lfi", "cache",
		"smuggling", "access-bypass", "graphql", "sensitive-leak", "exposed-git", "misc",
	}
	out := make([]StartRoute, 0, len(cats))
	for _, c := range cats {
		out = append(out, StartRoute{
			Template: "/" + c + "/{scope_target_id}/{tool}/scan",
			Method:   "POST",
			Handler:  RunVectorScan,
			IDField:  "scan_id",
		})
	}
	return out
}()

func nucleiSectionFor(row ActivityRow) string {
	if strings.EqualFold(row.ScopeTargetType, "Company") {
		return "company/nuclei"
	}
	return "wildcard/nuclei"
}

func vectorSectionFor(row ActivityRow) string {
	if row.Meta != nil {
		if cat, ok := row.Meta["category"].(string); ok && strings.TrimSpace(cat) != "" {
			return "url/" + strings.TrimSpace(cat)
		}
	}
	return "url/attack-vectors"
}

func customToolSectionFor(row ActivityRow) string {
	if row.Meta != nil {
		if sk, ok := row.Meta["step_key"].(string); ok && strings.TrimSpace(sk) != "" {
			parts := strings.Split(strings.TrimSpace(sk), "/")
			// custom/<wf_id>/<step_id>/<slug> -> <base>/<step_id>
			if len(parts) >= 3 && parts[0] == "custom" {
				base := strings.ToLower(strings.TrimSpace(row.ScopeTargetType))
				if base == "" {
					base = "wildcard"
				}
				return base + "/" + parts[2]
			}
			// <base>/<section>/own-<slug> -> <base>/<section>
			if len(parts) >= 2 {
				return parts[0] + "/" + parts[1]
			}
		}
	}
	base := strings.ToLower(strings.TrimSpace(row.ScopeTargetType))
	if base == "" {
		base = "wildcard"
	}
	return base + "/overview"
}

var (
	scanKindList = []ScanKind{
		// ---- Wildcard workflow ----
		{
			Key:             "amass",
			Tool:            "amass-enum",
			Label:           "Amass Enum",
			Workflow:        "wildcard",
			Section:         "wildcard/active-enumeration",
			Placements:      []string{"wildcard/active-enumeration"},
			Table:           "amass_scans",
			AutoScanColumn:  "auto_scan_session_id",
			ResultCountExpr: "(SELECT count(*)::int FROM subdomains sd WHERE sd.scan_id = t.scan_id)",
			ResultNoun:      "subdomains",
			UsesImage:       true,
			Reach:           ReachActive,
			Cancel:          CancelFlip,
			Stops:           StopsNow,
			OnCancel:        "discard",
			Deletable:       true,
			Children:        []string{"subdomains", "dns_records", "ips", "subnets", "asns"},
			StartRoutes:     []StartRoute{{Template: "/amass/run", Method: "POST", Handler: RunAmassScan}},
			Runners:         []RunnerRef{{File: "amassUtils.go", Func: "ExecuteAndParseAmassScan"}},
		},
		{
			Key:             "sublist3r",
			Tool:            "passive-osint",
			Label:           "Passive OSINT",
			Workflow:        "wildcard",
			Section:         "wildcard/subdomain-scraping",
			Placements:      []string{"wildcard/subdomain-scraping"},
			Table:           "sublist3r_scans",
			AutoScanColumn:  "auto_scan_session_id",
			ResultCountExpr: resultLineCountExpr,
			ResultNoun:      "subdomains",
			InProcess:       true,
			Reach:           ReachThirdPartyOnly,
			Cancel:          CancelFlip,
			Stops:           StopsNow,
			OnCancel:        "discard",
			Deletable:       true,
			StartRoutes:     []StartRoute{{Template: "/sublist3r/run", Method: "POST", Handler: RunSublist3rScan}},
			Runners:         []RunnerRef{{File: "subdomainScrapingUtils.go", Func: "ExecuteAndParseSublist3rScan", HasLoop: true}},
		},
		{
			Key:             "assetfinder",
			Tool:            "assetfinder",
			Label:           "Assetfinder",
			Workflow:        "wildcard",
			Section:         "wildcard/subdomain-scraping",
			Placements:      []string{"wildcard/subdomain-scraping"},
			Table:           "assetfinder_scans",
			AutoScanColumn:  "auto_scan_session_id",
			ResultCountExpr: resultLineCountExpr,
			ResultNoun:      "subdomains",
			Containers:      []string{"ars0n-framework-v2-assetfinder-1"},
			Reach:           ReachThirdPartyOnly,
			Cancel:          CancelFlip,
			Stops:           StopsNow,
			OnCancel:        "discard",
			Deletable:       true,
			StartRoutes:     []StartRoute{{Template: "/assetfinder/run", Method: "POST", Handler: RunAssetfinderScan}},
			Runners:         []RunnerRef{{File: "subdomainScrapingUtils.go", Func: "ExecuteAndParseAssetfinderScan"}},
		},
		{
			Key:             "gau",
			Tool:            "gau",
			Label:           "GAU",
			Workflow:        "wildcard",
			Section:         "wildcard/subdomain-scraping",
			Placements:      []string{"wildcard/subdomain-scraping"},
			Table:           "gau_scans",
			AutoScanColumn:  "auto_scan_session_id",
			ResultCountExpr: resultLineCountExpr,
			ResultNoun:      "subdomains",
			Containers:      []string{"ars0n-framework-v2-gau-1"},
			Reach:           ReachThirdPartyOnly,
			Cancel:          CancelFlip,
			Stops:           StopsNow,
			OnCancel:        "discard",
			Deletable:       true,
			StartRoutes:     []StartRoute{{Template: "/gau/run", Method: "POST", Handler: RunGauScan}},
			Runners:         []RunnerRef{{File: "subdomainScrapingUtils.go", Func: "ExecuteAndParseGauScan"}},
		},
		{
			Key:             "ctl",
			Tool:            "ctl",
			Label:           "CTL",
			Workflow:        "wildcard",
			Section:         "wildcard/subdomain-scraping",
			Placements:      []string{"wildcard/subdomain-scraping"},
			Table:           "ctl_scans",
			AutoScanColumn:  "auto_scan_session_id",
			ResultCountExpr: resultLineCountExpr,
			ResultNoun:      "subdomains",
			InProcess:       true,
			Reach:           ReachThirdPartyOnly,
			Cancel:          CancelFlip,
			Stops:           StopsNow,
			OnCancel:        "discard",
			Deletable:       true,
			StartRoutes:     []StartRoute{{Template: "/ctl/run", Method: "POST", Handler: RunCTLScan}},
			Runners:         []RunnerRef{{File: "subdomainScrapingUtils.go", Func: "ExecuteAndParseCTLScan"}},
		},
		{
			Key:             "subfinder",
			Tool:            "subfinder",
			Label:           "Subfinder",
			Workflow:        "wildcard",
			Section:         "wildcard/subdomain-scraping",
			Placements:      []string{"wildcard/subdomain-scraping"},
			Table:           "subfinder_scans",
			AutoScanColumn:  "auto_scan_session_id",
			ResultCountExpr: resultLineCountExpr,
			ResultNoun:      "subdomains",
			Containers:      []string{"ars0n-framework-v2-subfinder-1"},
			Reach:           ReachThirdPartyOnly,
			Cancel:          CancelFlip,
			Stops:           StopsNow,
			OnCancel:        "discard",
			Deletable:       true,
			StartRoutes:     []StartRoute{{Template: "/subfinder/run", Method: "POST", Handler: RunSubfinderScan}},
			Runners:         []RunnerRef{{File: "subdomainScrapingUtils.go", Func: "ExecuteAndParseSubfinderScan"}},
		},
		{
			Key:             "httpx",
			Tool:            "httpx",
			Label:           "httpx",
			Workflow:        "wildcard",
			Section:         "wildcard/consolidate-round-1",
			Placements:      []string{"wildcard/consolidate-round-1", "wildcard/consolidate-round-2", "wildcard/consolidate-round-3"},
			Table:           "httpx_scans",
			AutoScanColumn:  "auto_scan_session_id",
			ResultCountExpr: resultLineCountExpr,
			ResultNoun:      "live web servers",
			Containers:      []string{"ars0n-framework-v2-httpx-1"},
			Reach:           ReachActive,
			Cancel:          CancelFlip,
			Stops:           StopsNow,
			OnCancel:        "discard",
			Deletable:       true,
			StartRoutes:     []StartRoute{{Template: "/httpx/run", Method: "POST", Handler: RunHttpxScan}},
			Runners:         []RunnerRef{{File: "liveWebServers.go", Func: "ExecuteAndParseHttpxScan"}},
		},
		{
			Key:             "shuffledns",
			Tool:            "shuffledns",
			Label:           "ShuffleDNS",
			Workflow:        "wildcard",
			Section:         "wildcard/brute-force",
			Placements:      []string{"wildcard/brute-force"},
			Table:           "shuffledns_scans",
			AutoScanColumn:  "auto_scan_session_id",
			ResultCountExpr: resultLineCountExpr,
			ResultNoun:      "subdomains",
			Containers:      []string{"ars0n-framework-v2-shuffledns-1"},
			Reach:           ReachActive,
			Cancel:          CancelFlip,
			Stops:           StopsNow,
			OnCancel:        "discard",
			Deletable:       true,
			StartRoutes: []StartRoute{
				{Template: "/shuffledns/run", Method: "POST", Handler: RunShuffleDNSScan},
				// Stores its row in shuffledns_scans, not in shufflednscustom_scans.
				{Template: "/cewl-wordlist/run", Method: "POST", Handler: RunShuffleDNSWithWordlist},
			},
			Runners: []RunnerRef{
				{File: "bruteForceUtils.go", Func: "ExecuteAndParseShuffleDNSScan"},
				{File: "bruteForceUtils.go", Func: "ExecuteAndParseShuffleDNSWithWordlist"},
			},
		},
		{
			Key:             "cewl",
			Tool:            "cewl",
			Label:           "CeWL",
			Workflow:        "wildcard",
			Section:         "wildcard/brute-force",
			Placements:      []string{"wildcard/brute-force"},
			Table:           "cewl_scans",
			AutoScanColumn:  "auto_scan_session_id",
			ResultCountExpr: resultLineCountExpr,
			ResultNoun:      "words",
			Containers:      []string{"ars0n-framework-v2-cewl-1"},
			Reach:           ReachActive,
			Cancel:          CancelFlip,
			Stops:           StopsNow,
			OnCancel:        "discard",
			Deletable:       true,
			StartRoutes: []StartRoute{
				{Template: "/cewl/run", Method: "POST", Handler: RunCeWLScan},
				{Template: "/cewl-urls/run", Method: "POST", Handler: RunCeWLScansForUrls},
			},
			Runners: []RunnerRef{{File: "bruteForceUtils.go", Func: "ExecuteAndParseCeWLScan", HasLoop: true}},
		},
		{
			Key:             "shufflednscustom",
			Aliases:         []string{"shuffledns_custom"},
			Tool:            "shuffledns",
			Label:           "ShuffleDNS",
			Workflow:        "wildcard",
			Section:         "wildcard/brute-force",
			Placements:      []string{"wildcard/brute-force"},
			Table:           "shufflednscustom_scans",
			AutoScanColumn:  "auto_scan_session_id",
			ResultCountExpr: resultLineCountExpr,
			ResultNoun:      "subdomains",
			Containers:      []string{"ars0n-framework-v2-shuffledns-1"},
			Reach:           ReachActive,
			Cancel:          CancelFlip,
			Stops:           StopsNow,
			OnCancel:        "discard",
			Deletable:       true,
			Runners:         []RunnerRef{{File: "bruteForceUtils.go", Func: "ExecuteAndParseCeWLScan", IDVar: "shuffleDNSScanID"}},
		},
		{
			Key:             "gospider",
			Tool:            "gospider",
			Label:           "GoSpider",
			Workflow:        "wildcard",
			Section:         "wildcard/javascript-discovery",
			Placements:      []string{"wildcard/javascript-discovery"},
			Table:           "gospider_scans",
			AutoScanColumn:  "auto_scan_session_id",
			ResultCountExpr: resultLineCountExpr,
			ResultNoun:      "subdomains",
			Containers:      []string{"ars0n-framework-v2-gospider-1"},
			Reach:           ReachActive,
			Cancel:          CancelFlip,
			Stops:           StopsNow,
			OnCancel:        "discard",
			Deletable:       true,
			StartRoutes:     []StartRoute{{Template: "/gospider/run", Method: "POST", Handler: RunGoSpiderScan}},
			Runners:         []RunnerRef{{File: "javaScriptLinkDiscovery.go", Func: "executeAndParseGoSpiderScan", HasLoop: true}},
		},
		{
			Key:             "subdomainizer",
			Tool:            "subdomainizer",
			Label:           "Subdomainizer",
			Workflow:        "wildcard",
			Section:         "wildcard/javascript-discovery",
			Placements:      []string{"wildcard/javascript-discovery"},
			Table:           "subdomainizer_scans",
			AutoScanColumn:  "auto_scan_session_id",
			ResultCountExpr: resultLineCountExpr,
			ResultNoun:      "subdomains",
			Containers:      []string{"ars0n-framework-v2-subdomainizer-1"},
			Reach:           ReachActive,
			Cancel:          CancelFlip,
			Stops:           StopsNow,
			OnCancel:        "discard",
			Deletable:       true,
			StartRoutes:     []StartRoute{{Template: "/subdomainizer/run", Method: "POST", Handler: RunSubdomainizerScan}},
			Runners:         []RunnerRef{{File: "javaScriptLinkDiscovery.go", Func: "executeAndParseSubdomainizerScan", HasLoop: true}},
		},
		{
			Key:            "nuclei_screenshot",
			Aliases:        []string{"nuclei-screenshot"},
			Tool:           "nuclei-screenshot",
			Label:          "Screenshots",
			Workflow:       "wildcard",
			Section:        "wildcard/overview",
			Placements:     []string{"wildcard/overview"},
			Table:          "nuclei_screenshots",
			AutoScanColumn: "auto_scan_session_id",
			Containers:     []string{"ars0n-framework-v2-nuclei-1"},
			Reach:          ReachActive,
			Cancel:         CancelFlip,
			Stops:          StopsNow,
			OnCancel:       "salvage",
			StartRoutes: []StartRoute{
				{Template: "/nuclei-screenshot/run", Method: "POST", Handler: RunNucleiScreenshotScan},
				{Template: "/scopetarget/{id}/nuclei-screenshot/run", Method: "POST", Handler: RunNucleiScreenshotScan},
			},
			Runners: []RunnerRef{{File: "screenshotUtils.go", Func: "ExecuteAndParseNucleiScreenshotScan"}},
		},
		{
			Key:                 "metadata",
			Tool:                "metadata",
			Label:               "Metadata reconnaissance",
			Workflow:            "wildcard",
			Section:             "wildcard/decision-point",
			Placements:          []string{"wildcard/decision-point"},
			Table:               "metadata_scans",
			AutoScanColumn:      "auto_scan_session_id",
			CancelRequestedExpr: "COALESCE(t.cancel_requested, false)",
			Progress:            ProgressExprs{Done: "t.processed_urls", Total: "t.total_urls", Label: "t.current_step", Item: "t.current_url"},
			ProgressUnit:        "URL",
			TotalKnown:          true,
			Containers:          []string{"ars0n-framework-v2-nuclei-1", "ars0n-framework-v2-katana-1", "ars0n-framework-v2-ffuf-1"},
			Reach:               ReachIntrusive,
			Cancel:              CancelAdapter,
			Adapter:             cancelMetadataAdapter,
			Stops:               StopsNow,
			OnCancel:            "keep",
			StartRoutes:         []StartRoute{{Template: "/metadata/run", Method: "POST", Handler: RunMetaDataScan}},
		},
		{
			Key:            "nuclei",
			Tool:           "nuclei",
			Label:          "Nuclei",
			Workflow:       "wildcard",
			Section:        "wildcard/nuclei",
			Placements:     []string{"wildcard/nuclei", "company/nuclei"},
			SectionFor:     nucleiSectionFor,
			Table:          "nuclei_scans",
			AutoScanColumn: "auto_scan_session_id",
			Containers:     []string{"ars0n-framework-v2-nuclei-1"},
			Reach:          ReachIntrusive,
			Cancel:         CancelFlip,
			Stops:          StopsNow,
			OnCancel:       "salvage",
			StartRoutes:    []StartRoute{{Template: "/scopetarget/{id}/scans/nuclei/start", Method: "POST"}},
			Runners:        []RunnerRef{{File: "nucleiUtils.go", Func: "executeNucleiScan"}},
		},

		// ---- Company workflow ----
		{
			Key:            "amass_intel",
			Aliases:        []string{"amass-intel"},
			Tool:           "amass-intel",
			Label:          "Amass Intel",
			Workflow:       "company",
			Section:        "company/network-ranges",
			Placements:     []string{"company/network-ranges"},
			Table:          "amass_intel_scans",
			AutoScanColumn: "auto_scan_session_id",
			UsesImage:      true,
			Reach:          ReachActive,
			Cancel:         CancelFlip,
			Stops:          StopsNow,
			OnCancel:       "discard",
			StartRoutes:    []StartRoute{{Template: "/amass-intel/run", Method: "POST", Handler: RunAmassIntelScan}},
			Runners:        []RunnerRef{{File: "amassIntelUtils.go", Func: "ExecuteAmassIntelScan"}},
		},
		{
			Key:            "metabigor_company",
			Aliases:        []string{"metabigor-company"},
			Tool:           "metabigor",
			Label:          "Metabigor",
			Workflow:       "company",
			Section:        "company/network-ranges",
			Placements:     []string{"company/network-ranges"},
			Table:          "metabigor_company_scans",
			AutoScanColumn: "auto_scan_session_id",
			Containers:     []string{"ars0n-framework-v2-metabigor-1"},
			Reach:          ReachThirdPartyOnly,
			Cancel:         CancelFlip,
			Stops:          StopsNow,
			OnCancel:       "keep",
			StartRoutes: []StartRoute{
				{Template: "/metabigor-company/run", Method: "POST", Handler: RunMetabigorCompanyScan},
				{Template: "/metabigor-asn/run", Method: "POST", Handler: RunMetabigorASNScan},
				{Template: "/metabigor-ip/run", Method: "POST", Handler: RunMetabigorIPIntelligence},
			},
			Runners: []RunnerRef{
				{File: "metabigorCompanyUtils.go", Func: "ExecuteMetabigorCompanyScan"},
				{File: "metabigorCompanyUtils.go", Func: "ExecuteMetabigorASNScan"},
				{File: "metabigorCompanyUtils.go", Func: "ExecuteMetabigorIPIntelligence"},
			},
		},
		{
			Key:             "ip_port_scan",
			Aliases:         []string{"ip-port", "ip_port", "ip-port-scan"},
			Tool:            "ip-port",
			Label:           "IP/Port scan",
			Workflow:        "company",
			Section:         "company/live-web-servers",
			Placements:      []string{"company/live-web-servers"},
			Table:           "ip_port_scans",
			ErrorColumn:     "error_message",
			AutoScanColumn:  "auto_scan_session_id",
			ProgressUnit:    "port",
			TotalKnown:      true,
			ResultCountExpr: "COALESCE(t.live_web_servers_found, 0)",
			ResultNoun:      "live web servers",
			InProcess:       true,
			Reach:           ReachActive,
			Cancel:          CancelFlip,
			Stops:           StopsNow,
			OnCancel:        "keep",
			StartRoutes:     []StartRoute{{Template: "/ip-port-scan/run", Method: "POST", Handler: RunIPPortScan}},
			Runners:         []RunnerRef{{File: "ipPortScanUtils.go", Func: "ExecuteIPPortScan", HasLoop: true}},
		},
		{
			Key:          "company_metadata",
			Aliases:      []string{"company-metadata", "metadata_company"},
			Tool:         "metadata",
			Label:        "Metadata reconnaissance",
			Workflow:     "company",
			Section:      "company/live-web-servers",
			Placements:   []string{"company/live-web-servers"},
			Table:        "company_metadata_scans",
			ErrorColumn:  "error_message",
			ProgressUnit: "URL",
			TotalKnown:   true,
			Containers:   []string{"ars0n-framework-v2-katana-1", "ars0n-framework-v2-ffuf-1", "ars0n-framework-v2-nuclei-1"},
			Reach:        ReachActive,
			Cancel:       CancelFlip,
			Stops:        StopsNow,
			OnCancel:     "keep",
			StartRoutes:  []StartRoute{{Template: "/metadata/run-company", Method: "POST", Handler: RunCompanyMetaDataScan}},
			Runners:      []RunnerRef{{File: "metaDataUtils.go", Func: "ExecuteAndParseCompanyMetaDataScan", HasLoop: true}},
		},
		{
			Key:            "ctl_company",
			Aliases:        []string{"ctl-company"},
			Tool:           "ctl",
			Label:          "CTL",
			Workflow:       "company",
			Section:        "company/root-domains-no-key",
			Placements:     []string{"company/root-domains-no-key"},
			Table:          "ctl_company_scans",
			AutoScanColumn: "auto_scan_session_id",
			InProcess:      true,
			Reach:          ReachThirdPartyOnly,
			Cancel:         CancelFlip,
			Stops:          StopsNow,
			OnCancel:       "discard",
			StartRoutes:    []StartRoute{{Template: "/ctl-company/run", Method: "POST", Handler: RunCTLCompanyScan}},
			Runners:        []RunnerRef{{File: "companyDomainUtils.go", Func: "ExecuteAndParseCTLCompanyScan"}},
		},
		{
			Key:            "securitytrails_company",
			Aliases:        []string{"securitytrails-company"},
			Tool:           "securitytrails",
			Label:          "SecurityTrails",
			Workflow:       "company",
			Section:        "company/root-domains-api-key",
			Placements:     []string{"company/root-domains-api-key"},
			Table:          "securitytrails_company_scans",
			AutoScanColumn: "auto_scan_session_id",
			InProcess:      true,
			Reach:          ReachThirdPartyOnly,
			Cancel:         CancelFlip,
			Stops:          StopsNow,
			OnCancel:       "discard",
			StartRoutes:    []StartRoute{{Template: "/securitytrails-company/run", Method: "POST", Handler: RunSecurityTrailsCompanyScan}},
			Runners:        []RunnerRef{{File: "securitytrailsCompanyUtils.go", Func: "ExecuteSecurityTrailsCompanyScan"}},
		},
		{
			Key:            "github_recon",
			Aliases:        []string{"github-recon"},
			Tool:           "github-recon",
			Label:          "GitHub Recon Tools",
			Workflow:       "company",
			Section:        "company/root-domains-api-key",
			Placements:     []string{"company/root-domains-api-key"},
			Table:          "github_recon_scans",
			AutoScanColumn: "auto_scan_session_id",
			Containers:     []string{"ars0n-framework-v2-github-recon-1"},
			Reach:          ReachThirdPartyOnly,
			Cancel:         CancelFlip,
			Stops:          StopsNow,
			OnCancel:       "discard",
			StartRoutes:    []StartRoute{{Template: "/github-recon/run", Method: "POST", Handler: RunGitHubReconScan}},
			Runners:        []RunnerRef{{File: "githubReconUtils.go", Func: "ExecuteGitHubReconScan"}},
		},
		{
			Key:            "shodan_company",
			Aliases:        []string{"shodan-company"},
			Tool:           "shodan",
			Label:          "Shodan CLI / API",
			Workflow:       "company",
			Section:        "company/root-domains-api-key",
			Placements:     []string{"company/root-domains-api-key"},
			Table:          "shodan_company_scans",
			AutoScanColumn: "auto_scan_session_id",
			InProcess:      true,
			Reach:          ReachThirdPartyOnly,
			Cancel:         CancelFlip,
			Stops:          StopsNow,
			OnCancel:       "discard",
			StartRoutes:    []StartRoute{{Template: "/shodan-company/run", Method: "POST", Handler: RunShodanCompanyScan}},
			Runners:        []RunnerRef{{File: "shodanCompanyUtils.go", Func: "ExecuteShodanCompanyScan", HasLoop: true}},
		},
		{
			Key:            "censys_company",
			Aliases:        []string{"censys-company"},
			Tool:           "censys",
			Label:          "Censys",
			Workflow:       "company",
			Section:        "company/root-domains-api-key",
			Placements:     []string{"company/root-domains-api-key"},
			Table:          "censys_company_scans",
			AutoScanColumn: "auto_scan_session_id",
			InProcess:      true,
			Reach:          ReachThirdPartyOnly,
			Cancel:         CancelFlip,
			Stops:          StopsNow,
			OnCancel:       "discard",
			StartRoutes:    []StartRoute{{Template: "/censys-company/run", Method: "POST", Handler: RunCensysCompanyScan}},
			Runners:        []RunnerRef{{File: "censysCompanyUtils.go", Func: "ExecuteCensysCompanyScan", HasLoop: true}},
		},
		{
			Key:         "investigate",
			Tool:        "investigate",
			Label:       "Investigate root domains",
			Workflow:    "company",
			Section:     "company/consolidate-root-domains",
			Placements:  []string{"company/consolidate-root-domains"},
			Table:       "investigate_scans",
			InProcess:   true,
			Reach:       ReachActive,
			Cancel:      CancelFlip,
			Stops:       StopsNow,
			OnCancel:    "salvage",
			StartRoutes: []StartRoute{{Template: "/investigate/run", Method: "POST", Handler: RunInvestigateScan}},
			Runners:     []RunnerRef{{File: "investigateUtils.go", Func: "ExecuteInvestigateScan", HasLoop: true}},
		},
		{
			Key:             "investigate_fqdns",
			Aliases:         []string{"investigate-fqdns"},
			Tool:            "investigate-fqdns",
			Label:           "Investigate domains",
			Workflow:        "company",
			Section:         "company/attack-surface",
			Placements:      []string{"company/attack-surface"},
			Table:           "fqdn_investigation_runs",
			ProgressUnit:    "domain",
			TotalKnown:      true,
			ResultCountExpr: "COALESCE(t.result_count, 0)",
			ResultNoun:      "domains",
			InProcess:       true,
			Reach:           ReachActive,
			Cancel:          CancelFlip,
			Stops:           StopsAfterCurrentTarget,
			OnCancel:        "keep",
			StartRoutes:     []StartRoute{{Template: "/investigate-fqdns/{scope_target_id}", Method: "POST", Handler: InvestigateFQDNs}},
			Runners:         []RunnerRef{{File: "fqdnInvestigationRun.go", Func: "ExecuteFQDNInvestigation", HasLoop: true}},
		},
		{
			Key:          "amass_enum_company",
			Aliases:      []string{"amass-enum-company"},
			Tool:         "amass-enum",
			Label:        "Amass Enum",
			Workflow:     "company",
			Section:      "company/cloud-assets-dns",
			Placements:   []string{"company/cloud-assets-dns"},
			Table:        "amass_enum_company_scans",
			ProgressUnit: "domain",
			TotalKnown:   true,
			UsesImage:    true,
			Reach:        ReachActive,
			Cancel:       CancelFlip,
			Stops:        StopsNow,
			OnCancel:     "keep",
			StartRoutes:  []StartRoute{{Template: "/amass-enum-company/run/{scope_target_id}", Method: "POST", Handler: RunAmassEnumCompanyScan}},
			Runners:      []RunnerRef{{File: "amassEnumUtils.go", Func: "ExecuteAmassEnumCompanyScan", HasLoop: true}},
		},
		{
			Key:          "dnsx_company",
			Aliases:      []string{"dnsx-company"},
			Tool:         "dnsx",
			Label:        "dnsx",
			Workflow:     "company",
			Section:      "company/cloud-assets-dns",
			Placements:   []string{"company/cloud-assets-dns"},
			Table:        "dnsx_company_scans",
			ProgressUnit: "domain",
			TotalKnown:   true,
			Containers:   []string{"ars0n-framework-v2-dnsx-1"},
			Reach:        ReachActive,
			Cancel:       CancelFlip,
			Stops:        StopsNow,
			OnCancel:     "keep",
			StartRoutes:  []StartRoute{{Template: "/dnsx-company/run/{scope_target_id}", Method: "POST", Handler: RunDNSxCompanyScan}},
			Runners:      []RunnerRef{{File: "dnsxUtils.go", Func: "ExecuteDNSxCompanyScan", HasLoop: true}},
		},
		{
			Key:            "cloud_enum",
			Aliases:        []string{"cloud-enum"},
			Tool:           "cloud-enum",
			Label:          "Cloud Enum",
			Workflow:       "company",
			Section:        "company/cloud-assets-brute-force",
			Placements:     []string{"company/cloud-assets-brute-force"},
			Table:          "cloud_enum_scans",
			AutoScanColumn: "auto_scan_session_id",
			Containers:     []string{"ars0n-framework-v2-cloud_enum-1"},
			Reach:          ReachActive,
			Cancel:         CancelFlip,
			Stops:          StopsNow,
			OnCancel:       "salvage",
			StartRoutes:    []StartRoute{{Template: "/cloud-enum/run", Method: "POST", Handler: RunCloudEnumScan}},
			Runners:        []RunnerRef{{File: "cloudEnumUtils.go", Func: "ExecuteAndParseCloudEnumScan"}},
		},
		{
			Key:            "katana_company",
			Aliases:        []string{"katana-company"},
			Tool:           "katana",
			Label:          "Katana",
			Workflow:       "company",
			Section:        "company/cloud-assets-brute-force",
			Placements:     []string{"company/cloud-assets-brute-force"},
			Table:          "katana_company_scans",
			AutoScanColumn: "auto_scan_session_id",
			ProgressUnit:   "domain",
			TotalKnown:     true,
			Containers:     []string{"ars0n-framework-v2-katana-1"},
			Reach:          ReachActive,
			Cancel:         CancelFlip,
			Stops:          StopsNow,
			OnCancel:       "keep",
			StartRoutes:    []StartRoute{{Template: "/katana-company/run/{scope_target_id}", Method: "POST", Handler: RunKatanaCompanyScan}},
			Runners:        []RunnerRef{{File: "katanaCompanyUtils.go", Func: "ExecuteKatanaCompanyScan", HasLoop: true}},
		},

		// ---- URL workflow ----
		{
			Key:         "waf_probe",
			Aliases:     []string{"waf-probe"},
			Tool:        "waf-probe",
			Label:       "Routing and WAF probe",
			Workflow:    "url",
			Section:     "url/starting-point",
			Placements:  []string{"url/starting-point"},
			Table:       "waf_probe_scans",
			Containers:  []string{"ars0n-framework-v2-waf-probe-1"},
			Reach:       ReachIntrusive,
			Cancel:      CancelAdapter,
			Adapter:     cancelWAFProbeAdapter,
			Stops:       StopsNow,
			OnCancel:    "salvage",
			StartRoutes: []StartRoute{{Template: "/waf-probe/run", Method: "POST", Handler: RunWAFProbeScan}},
		},
		{
			Key:          "waf_probe_run",
			Aliases:      []string{"waf-probe-run"},
			Tool:         "waf-probe",
			Label:        "Routing and WAF probe",
			Workflow:     "url",
			Section:      "url/starting-point",
			Placements:   []string{"url/starting-point"},
			Table:        "waf_probe_scans",
			IDColumn:     "run_id",
			ProgressUnit: "endpoint",
			TotalKnown:   true,
			Containers:   []string{"ars0n-framework-v2-waf-probe-1"},
			Reach:        ReachIntrusive,
			Cancel:       CancelAdapter,
			Adapter:      cancelWAFProbeRunAdapter,
			Stops:        StopsNow,
			OnCancel:     "salvage",
			Aggregate:    true,
			StartRoutes:  []StartRoute{{Template: "/waf-probe/run-multi", Method: "POST", Handler: RunWAFProbeMultiScan, IDField: "run_id"}},
		},
		{
			Key:          "flow_detection",
			Aliases:      []string{"flow-detection"},
			Tool:         "flow-detection",
			Label:        "Request flow replay",
			Workflow:     "url",
			Section:      "url/request-flows",
			Placements:   []string{"url/request-flows"},
			Table:        "flow_detection_runs",
			IDColumn:     "id",
			ErrorColumn:  "last_error",
			Progress:     ProgressExprs{Done: "t.sent_count", Total: "t.planned_count"},
			ProgressUnit: "request",
			TotalKnown:   true,
			InProcess:    true,
			Reach:        ReachActive,
			Cancel:       CancelAdapter,
			Adapter:      cancelFlowDetectionAdapter,
			Stops:        StopsAfterCurrentTarget,
			OnCancel:     "keep",
			StartRoutes:  []StartRoute{{Template: "/flow-detection/{scope_target_id}/run", Method: "POST", Handler: StartFlowDetection, IDField: "run_id"}},
		},
		{
			Key:         "detected_flow_run",
			Aliases:     []string{"detected-flow-run"},
			Tool:        "detected-flow-run",
			Label:       "Flow replay",
			Workflow:    "url",
			Section:     "url/request-flows",
			Placements:  []string{"url/request-flows"},
			InProcess:   true,
			Reach:       ReachIntrusive,
			Cancel:      CancelAdapter,
			Adapter:     cancelDetectedFlowRunAdapter,
			Stops:       StopsAfterCurrentTarget,
			OnCancel:    "keep",
			MemoryOnly:  true,
			StartRoutes: []StartRoute{{Template: "/replay-request/flow/{flow_id}/run", Method: "POST", Handler: RunDetectedFlow, IDField: "run_id"}},
		},
		{
			Key:         "session_refresh",
			Aliases:     []string{"session-refresh"},
			Tool:        "session-refresh",
			Label:       "Session refresh",
			Workflow:    "url",
			Section:     "url/authentication",
			Placements:  []string{"url/authentication"},
			Table:       "session_refresh_runs",
			IDColumn:    "id",
			ErrorColumn: "outcome_detail",
			InProcess:   true,
			Reach:       ReachActive,
			Cancel:      CancelAdapter,
			Adapter:     cancelSessionRefreshAdapter,
			Stops:       StopsNow,
			OnCancel:    "keep",
			StartRoutes: []StartRoute{
				{Template: "/session-tokens/{id}/refresh", Method: "POST", Handler: RefreshSessionToken, IDField: "run_id"},
				{Template: "/session-tokens/{id}/refresh-recapture", Method: "POST", Handler: RecaptureSessionToken, IDField: "run_id"},
				{Template: "/session-tokens/{id}/prove-refresh", Method: "POST", Handler: ProveSessionRefreshHandler, IDField: "run_id"},
			},
			// The run reached its end, but a refresh that brought no new value did not do its job.
			RawStatusExpr: `CASE WHEN t.status = 'completed' AND NOT t.new_value_set THEN 'failed' ELSE t.status END`,
		},
		{
			Key:             "waybackurls",
			Tool:            "waybackurls",
			Label:           "waybackurls",
			Workflow:        "url",
			Section:         "url/archive-js-mining",
			Placements:      []string{"url/archive-js-mining"},
			Table:           "waybackurls_scans",
			ProgressUnit:    "archive",
			TotalKnown:      true,
			ResultCountExpr: "(SELECT count(*)::int FROM discovered_endpoints de WHERE de.scan_id = t.scan_id)",
			ResultNoun:      "endpoints",
			Containers:      []string{"ars0n-framework-v2-waybackurls-1"},
			Reach:           ReachThirdPartyOnly,
			Cancel:          CancelFlip,
			Stops:           StopsNow,
			OnCancel:        "salvage",
			StartRoutes:     []StartRoute{{Template: "/waybackurls/run", Method: "POST", Handler: RunWaybackURLsScan}},
			Runners:         []RunnerRef{{File: "urlScanUtils.go", Func: "ExecuteAndParseWaybackURLsScan"}},
		},
		{
			Key:             "linkfinder_url",
			Aliases:         []string{"linkfinder-url"},
			Tool:            "linkfinder",
			Label:           "LinkFinder",
			Workflow:        "url",
			Section:         "url/archive-js-mining",
			Placements:      []string{"url/archive-js-mining"},
			Table:           "linkfinder_url_scans",
			ResultCountExpr: "(SELECT count(*)::int FROM discovered_endpoints de WHERE de.scan_id = t.scan_id)",
			ResultNoun:      "endpoints",
			Containers:      []string{"ars0n-framework-v2-linkfinder-1"},
			Reach:           ReachActive,
			Cancel:          CancelFlip,
			Stops:           StopsNow,
			OnCancel:        "salvage",
			StartRoutes:     []StartRoute{{Template: "/linkfinder-url/run", Method: "POST", Handler: RunLinkFinderURLScan}},
			Runners:         []RunnerRef{{File: "urlScanUtils.go", Func: "ExecuteAndParseLinkFinderURLScan", HasLoop: true}},
		},
		{
			Key:             "gau_url",
			Aliases:         []string{"gau-url"},
			Tool:            "gau",
			Label:           "GAU",
			Workflow:        "url",
			Section:         "url/archive-js-mining",
			Placements:      []string{"url/archive-js-mining"},
			Table:           "gau_url_scans",
			ProgressUnit:    "archive",
			TotalKnown:      true,
			ResultCountExpr: "(SELECT count(*)::int FROM discovered_endpoints de WHERE de.scan_id = t.scan_id)",
			ResultNoun:      "endpoints",
			Containers:      []string{"ars0n-framework-v2-gau-1"},
			Reach:           ReachThirdPartyOnly,
			Cancel:          CancelFlip,
			Stops:           StopsNow,
			OnCancel:        "salvage",
			StartRoutes:     []StartRoute{{Template: "/gau-url/run", Method: "POST", Handler: RunGAUURLScan}},
			Runners:         []RunnerRef{{File: "urlScanUtils.go", Func: "ExecuteAndParseGAUURLScan"}},
		},
		{
			Key:             "katana_url",
			Aliases:         []string{"katana-url"},
			Tool:            "katana",
			Label:           "Katana",
			Workflow:        "url",
			Section:         "url/live-crawling",
			Placements:      []string{"url/live-crawling"},
			Table:           "katana_url_scans",
			ProgressUnit:    "host",
			TotalKnown:      true,
			ResultCountExpr: "(SELECT count(*)::int FROM discovered_endpoints de WHERE de.scan_id = t.scan_id)",
			ResultNoun:      "endpoints",
			Containers:      []string{"ars0n-framework-v2-katana-1"},
			Reach:           ReachActive,
			Cancel:          CancelFlip,
			Stops:           StopsNow,
			OnCancel:        "salvage",
			StartRoutes:     []StartRoute{{Template: "/katana-url/run", Method: "POST", Handler: RunKatanaURLScan}},
			Runners:         []RunnerRef{{File: "urlScanUtils.go", Func: "ExecuteAndParseKatanaURLScan"}},
		},
		{
			Key:             "gospider_url",
			Aliases:         []string{"gospider-url"},
			Tool:            "gospider",
			Label:           "GoSpider",
			Workflow:        "url",
			Section:         "url/live-crawling",
			Placements:      []string{"url/live-crawling"},
			Table:           "gospider_url_scans",
			ProgressUnit:    "host",
			TotalKnown:      true,
			ResultCountExpr: "(SELECT count(*)::int FROM discovered_endpoints de WHERE de.scan_id = t.scan_id)",
			ResultNoun:      "endpoints",
			Containers:      []string{"ars0n-framework-v2-gospider-1"},
			Reach:           ReachActive,
			Cancel:          CancelFlip,
			Stops:           StopsNow,
			OnCancel:        "salvage",
			StartRoutes:     []StartRoute{{Template: "/gospider-url/run", Method: "POST", Handler: RunGoSpiderURLScan}},
			Runners:         []RunnerRef{{File: "urlScanUtils.go", Func: "ExecuteAndParseGoSpiderURLScan"}},
		},
		{
			Key:         "endpoint_scan",
			Aliases:     []string{"endpoint-scan"},
			Tool:        "endpoint-scan",
			Label:       "Endpoint investigation",
			Workflow:    "url",
			Section:     "url/endpoints",
			Placements:  []string{"url/endpoints"},
			Table:       "endpoint_scan_runs",
			IDColumn:    "run_id",
			Progress:    ProgressExprs{Label: "t.phase"},
			InProcess:   true,
			Reach:       ReachActive,
			Cancel:      CancelAdapter,
			Adapter:     cancelEndpointScanAdapter,
			Stops:       StopsNow,
			OnCancel:    "keep",
			StartRoutes: []StartRoute{{Template: "/endpoint-scan/{scope_target_id}", Method: "POST", Handler: RunEndpointScan, IDField: "run_id"}},
		},
		{
			Key:          "endpoint_validation",
			Aliases:      []string{"endpoint-validation"},
			Tool:         "endpoint-validation",
			Label:        "Validate endpoints",
			Workflow:     "url",
			Section:      "url/endpoints",
			Placements:   []string{"url/endpoints"},
			Table:        "endpoint_validation_scans",
			Progress:     ProgressExprs{Done: "t.processed_endpoints", Total: "t.total_endpoints"},
			ProgressUnit: "endpoint",
			TotalKnown:   true,
			InProcess:    true,
			Reach:        ReachActive,
			Cancel:       CancelFlip,
			Stops:        StopsNow,
			OnCancel:     "keep",
			StartRoutes:  []StartRoute{{Template: "/endpoint-validation/{scope_target_id}", Method: "POST", Handler: RunEndpointValidation}},
			Runners:      []RunnerRef{{File: "endpointValidation.go", Func: "ExecuteEndpointValidation", HasLoop: true}},
		},
		{
			Key:          "endpoint_investigation",
			Aliases:      []string{"endpoint-investigation"},
			Tool:         "endpoint-investigation",
			Label:        "Investigate endpoints",
			Workflow:     "url",
			Section:      "url/endpoints",
			Placements:   []string{"url/endpoints"},
			Table:        "endpoint_investigation_scans",
			Progress:     ProgressExprs{Done: "t.processed_endpoints", Total: "t.total_endpoints"},
			ProgressUnit: "endpoint",
			TotalKnown:   true,
			InProcess:    true,
			Reach:        ReachActive,
			Cancel:       CancelFlip,
			Stops:        StopsNow,
			OnCancel:     "keep",
			StartRoutes:  []StartRoute{{Template: "/endpoint-investigation/{scope_target_id}", Method: "POST", Handler: RunEndpointInvestigation}},
			Runners:      []RunnerRef{{File: "endpointInvestigationUtils.go", Func: "ExecuteEndpointInvestigation", HasLoop: true}},
		},
		{
			Key:             "endpoint_consolidation",
			Aliases:         []string{"endpoint-consolidation"},
			Tool:            "endpoint-consolidation",
			Label:           "Consolidate endpoints",
			Workflow:        "url",
			Section:         "url/endpoints",
			Placements:      []string{"url/endpoints"},
			Table:           "endpoint_consolidation_runs",
			ResultCountExpr: "COALESCE(t.endpoint_count, 0)",
			ResultNoun:      "endpoints",
			InProcess:       true,
			Reach:           ReachNone,
			Cancel:          CancelNone,
			NoCancelReason:  "database_only",
			StartRoutes:     []StartRoute{{Template: "/consolidated-endpoints/{scope_target_id}/consolidate", Method: "POST", Handler: RunConsolidation}},
		},
		{
			Key:             "arjun",
			Tool:            "arjun",
			Label:           "Arjun",
			Workflow:        "url",
			Section:         "url/hidden-vectors-chunking",
			Placements:      []string{"url/hidden-vectors-chunking"},
			Table:           "arjun_scans",
			Progress:        ProgressExprs{Done: "t.processed_endpoints", Total: "t.total_endpoints"},
			ProgressUnit:    "endpoint",
			TotalKnown:      true,
			ResultCountExpr: "COALESCE(t.parameters_found, 0)",
			ResultNoun:      "parameters",
			Containers:      []string{"ars0n-framework-v2-arjun-1"},
			Reach:           ReachIntrusive,
			Cancel:          CancelFlip,
			Stops:           StopsNow,
			OnCancel:        "salvage",
			StartRoutes:     []StartRoute{{Template: "/arjun/run", Method: "POST", Handler: RunArjunScan}},
			Runners:         []RunnerRef{{File: "arjunUtils.go", Func: "ExecuteArjunScan", HasLoop: true}},
		},
		{
			Key:             "x8",
			Tool:            "x8",
			Label:           "x8",
			Workflow:        "url",
			Section:         "url/hidden-vectors-chunking",
			Placements:      []string{"url/hidden-vectors-chunking"},
			Table:           "x8_scans",
			Progress:        ProgressExprs{Done: "t.processed_endpoints", Total: "t.total_endpoints"},
			ProgressUnit:    "endpoint",
			TotalKnown:      true,
			ResultCountExpr: "COALESCE(t.parameters_found, 0)",
			ResultNoun:      "parameters",
			Containers:      []string{"ars0n-framework-v2-x8-1"},
			Reach:           ReachIntrusive,
			Cancel:          CancelFlip,
			Stops:           StopsNow,
			OnCancel:        "salvage",
			StartRoutes:     []StartRoute{{Template: "/x8/run", Method: "POST", Handler: RunX8Scan}},
			Runners:         []RunnerRef{{File: "x8Utils.go", Func: "ExecuteX8Scan", HasLoop: true}},
		},
		{
			Key:                 "fuzz_run",
			Aliases:             []string{"fuzz-run"},
			Tool:                "ffuf",
			Label:               "ffuf",
			Workflow:            "url",
			Section:             "url/hidden-vectors-brute-force",
			Placements:          []string{"url/hidden-vectors-brute-force"},
			Table:               "fuzz_runs",
			IDColumn:            "id",
			CancelRequestedExpr: "COALESCE(t.cancel_requested, false)",
			Progress:            ProgressExprs{Done: "t.steps_done", Total: "t.steps_total"},
			ProgressUnit:        "step",
			TotalKnown:          true,
			ResultCountExpr:     "COALESCE(t.findings_new, 0)",
			ResultNoun:          "findings",
			Containers:          []string{"ars0n-framework-v2-ffuf-1"},
			Reach:               ReachIntrusive,
			Cancel:              CancelAdapter,
			Adapter:             cancelFuzzRunAdapter,
			Stops:               StopsNow,
			OnCancel:            "keep",
			StartRoutes:         []StartRoute{{Template: "/fuzz/{scope_target_id}/run", Method: "POST", Handler: RunFuzzFlow, IDField: "run_id"}},
		},
		{
			Key:         "ffuf_url",
			Aliases:     []string{"ffuf-url"},
			Tool:        "ffuf",
			Label:       "ffuf",
			Workflow:    "url",
			Section:     "url/hidden-vectors-brute-force",
			Placements:  []string{"url/hidden-vectors-brute-force"},
			Table:       "ffuf_url_scans",
			Containers:  []string{"ars0n-framework-v2-ffuf-1"},
			Reach:       ReachIntrusive,
			Cancel:      CancelFlip,
			Stops:       StopsNow,
			OnCancel:    "salvage",
			StartRoutes: []StartRoute{{Template: "/ffuf-url/run", Method: "POST", Handler: RunFFUFURLScan}},
			Runners:     []RunnerRef{{File: "ffufURLScan.go", Func: "ExecuteAndParseFFUFURLScan"}},
		},
		{
			Key:            "ffuf",
			Tool:           "ffuf",
			Label:          "ffuf",
			Workflow:       "url",
			Section:        "url/hidden-vectors-brute-force",
			Placements:     []string{"url/hidden-vectors-brute-force"},
			Table:          "ffuf_scans",
			Cancel:         CancelNone,
			NoCancelReason: "no_runner",
		},
		{
			Key:                 "reflection_probe",
			Aliases:             []string{"reflection-probe"},
			Tool:                "reflection-probe",
			Label:               "Reflection probe",
			Workflow:            "url",
			Section:             "url/attack-vectors",
			Placements:          []string{"url/attack-vectors"},
			Table:               "vector_reflection_runs",
			IDColumn:            "id",
			CancelRequestedExpr: "COALESCE(t.cancel_requested, false)",
			Progress:            ProgressExprs{Done: "t.completed_probes", Total: "t.total_probes", Label: "t.phase"},
			ProgressUnit:        "probe",
			TotalKnown:          true,
			InProcess:           true,
			Reach:               ReachIntrusive,
			Cancel:              CancelAdapter,
			Adapter:             cancelReflectionProbeAdapter,
			Stops:               StopsAfterCurrentTarget,
			OnCancel:            "keep",
			StartRoutes:         []StartRoute{{Template: "/attack-vectors/{scope_target_id}/reflection-probe", Method: "POST", Handler: StartInvestigateHandler, IDField: "run_id"}},
		},
		{
			Key:                 "triage_run",
			Aliases:             []string{"triage-run", "triage"},
			Tool:                "triage",
			Label:               "Triage",
			Workflow:            "url",
			Section:             "url/attack-vectors",
			Placements:          []string{"url/attack-vectors"},
			Table:               "triage_runs",
			IDColumn:            "id",
			CancelRequestedExpr: "COALESCE(t.cancel_requested, false)",
			Progress:            ProgressExprs{Done: "t.completed_pairs", Total: "t.planned_pairs", Label: "t.phase"},
			ProgressUnit:        "pair",
			TotalKnown:          true,
			InProcess:           true,
			Reach:               ReachIntrusive,
			Cancel:              CancelAdapter,
			Adapter:             cancelTriageRunAdapter,
			Stops:               StopsAfterCurrentTarget,
			OnCancel:            "keep",
			StartRoutes:         []StartRoute{{Template: "/triage/{scope_target_id}/run", Method: "POST", Handler: StartTriageRunHandler, IDField: "run_id"}},
		},
		{
			Key:                 "vector_scan",
			Aliases:             []string{"vector-scan"},
			Tool:                "vector-scan",
			Label:               "Vector scan",
			Workflow:            "url",
			Section:             "",
			Placements:          []string{"url/xss", "url/sqli", "url/cmdi", "url/lfi", "url/redirect-ssrf", "url/cache", "url/smuggling", "url/access-bypass", "url/graphql", "url/sensitive-leak", "url/exposed-git", "url/misc"},
			SectionFor:          vectorSectionFor,
			Table:               "vector_scans",
			IDColumn:            "id",
			RawStatusExpr:       vectorRawStatusSQL,
			ErrorExpr:           vectorRunErrorSQL,
			CancelRequestedExpr: "COALESCE(t.cancel_requested, false)",
			Progress:            ProgressExprs{Done: "t.completed_vectors", Total: "t.eligible_vectors", Item: "t.current_host"},
			ProgressUnit:        "vector",
			TotalKnown:          true,
			ResultCountExpr:     "COALESCE(t.finding_count, 0)",
			ResultNoun:          "findings",
			Reach:               ReachIntrusive,
			Cancel:              CancelAdapter,
			Adapter:             cancelVectorScanAdapter,
			Stops:               StopsNow,
			OnCancel:            "keep",
			StartRoutes:         vectorScanStartRoutes,
		},

		// ---- Global ----
		{
			Key:                 "custom_tool",
			Aliases:             []string{"custom-tool"},
			Tool:                "custom-tool",
			Label:               "Custom tool",
			Workflow:            "global",
			Section:             "",
			SectionFor:          customToolSectionFor,
			Table:               "custom_tool_runs",
			CancelRequestedExpr: "COALESCE(t.cancel_requested, false)",
			ResultCountExpr:     "(SELECT COUNT(*) FROM custom_tool_items i WHERE i.scan_id = t.scan_id)",
			ResultNoun:          "results",
			UsesImage:           true,
			Reach:               ReachActive,
			Cancel:              CancelFlip,
			Stops:               StopsNow,
			OnCancel:            "keep",
			Deletable:           true,
			StartRoutes:         []StartRoute{{Template: "/scopetarget/{id}/custom-tools/{tool_id}/run", Method: "POST", Handler: HandleRunCustomTool}},
			Runners:             []RunnerRef{{File: "customToolRunner.go", Func: "ExecuteCustomToolRun", HasLoop: true}},
		},
		{
			Key:             "auto_scan",
			Aliases:         []string{"auto-scan"},
			Tool:            "auto-scan",
			Label:           "Auto scan",
			Workflow:        "global",
			Section:         "wildcard/overview",
			Placements:      []string{"wildcard/overview"},
			Table:           "auto_scan_sessions",
			IDColumn:        "id",
			ErrorColumn:     "error_message",
			StartedAtColumn: "started_at",
			Progress: ProgressExprs{
				Done:  "CASE WHEN t.steps_run IS NOT NULL AND jsonb_typeof(t.steps_run) = 'array' THEN jsonb_array_length(t.steps_run) ELSE 0 END",
				Total: "19",
			},
			ProgressUnit: "step",
			TotalKnown:   true,
			InProcess:    true,
			Reach:        ReachIntrusive,
			Cancel:       CancelAdapter,
			Adapter:      cancelAutoScanAdapter,
			Stops:        StopsAfterCurrentStep,
			OnCancel:     "keep",
			StartRoutes:  []StartRoute{{Template: "/api/auto-scan/session/start", Method: "POST", IDField: "session_id"}},
		},
	}

	scanKindIndex       map[string]ScanKind
	scanKindByTable     map[string]ScanKind
	scanKindByRoute     map[string]scanKindRouteMatch
	scanKindOrdered     []ScanKind
	scanKindKeysSorted  []string
	resolveAnyScanQuery string
)

type scanKindRouteMatch struct {
	kind  ScanKind
	route StartRoute
}

var workflowRank = map[string]int{
	"wildcard": 0,
	"company":  1,
	"url":      2,
	"global":   3,
}

func init() {
	scanKindOrdered = append([]ScanKind(nil), scanKindList...)
	sort.SliceStable(scanKindOrdered, func(i, j int) bool {
		wi, wj := workflowRank[scanKindOrdered[i].Workflow], workflowRank[scanKindOrdered[j].Workflow]
		if wi != wj {
			return wi < wj
		}
		if scanKindOrdered[i].Section != scanKindOrdered[j].Section {
			return scanKindOrdered[i].Section < scanKindOrdered[j].Section
		}
		return scanKindOrdered[i].Key < scanKindOrdered[j].Key
	})

	scanKindIndex = make(map[string]ScanKind, len(scanKindOrdered)*2)
	scanKindByTable = make(map[string]ScanKind, len(scanKindOrdered))
	scanKindByRoute = make(map[string]scanKindRouteMatch, len(scanKindOrdered)*2)
	scanKindKeysSorted = make([]string, 0, len(scanKindOrdered))
	arms := make([]string, 0, len(scanKindOrdered))

	for _, k := range scanKindOrdered {
		scanKindKeysSorted = append(scanKindKeysSorted, k.Key)
		scanKindIndex[strings.ToLower(k.Key)] = k
		for _, alias := range k.Aliases {
			scanKindIndex[strings.ToLower(alias)] = k
		}
		if !k.MemoryOnly && !k.Aggregate && k.Table != "" {
			scanKindByTable[k.Table] = k
			arms = append(arms, fmt.Sprintf(
				`SELECT COALESCE(%s::text, '') AS t FROM %s WHERE %s = $1::uuid`,
				k.targetCol(), k.Table, k.idCol(),
			))
		}
		for _, sr := range k.StartRoutes {
			method := strings.ToUpper(strings.TrimSpace(sr.Method))
			if method == "" {
				method = "POST"
			}
			scanKindByRoute[method+" "+sr.Template] = scanKindRouteMatch{kind: k, route: sr}
		}
	}

	sort.Strings(scanKindKeysSorted)
	resolveAnyScanQuery = "SELECT t FROM (" + strings.Join(arms, " UNION ALL ") + ") u LIMIT 1"
}

// ScanKinds returns every registered scan kind in stable order (workflow, section, key).
func ScanKinds() []ScanKind {
	out := make([]ScanKind, len(scanKindOrdered))
	copy(out, scanKindOrdered)
	return out
}

// ScanKindByKey resolves a canonical key or any explicit alias, case-insensitively.
// "any" is never a key or an alias.
func ScanKindByKey(key string) (ScanKind, bool) {
	k, ok := scanKindIndex[strings.ToLower(strings.TrimSpace(key))]
	return k, ok
}

// ScanKindByTable resolves a non-aggregate, non-memory kind by its run table name.
func ScanKindByTable(table string) (ScanKind, bool) {
	k, ok := scanKindByTable[strings.TrimSpace(table)]
	return k, ok
}

// ScanKindByStartRoute resolves the kind and StartRoute registered for a gorilla/mux path template and HTTP method.
func ScanKindByStartRoute(template, method string) (ScanKind, StartRoute, bool) {
	m, ok := scanKindByRoute[strings.ToUpper(strings.TrimSpace(method))+" "+strings.TrimSpace(template)]
	if !ok {
		return ScanKind{}, StartRoute{}, false
	}
	return m.kind, m.route, true
}

// ScanKindKeys returns the sorted list of canonical scan kind keys.
func ScanKindKeys() []string {
	out := make([]string, len(scanKindKeysSorted))
	copy(out, scanKindKeysSorted)
	return out
}

// ResolveScanTargetID returns the owning scope_target_id for one run of kind.
// An empty string with a nil error means the run exists and has no scope target.
// Returns pgx.ErrNoRows without querying when the database is unavailable or runID is invalid.
func ResolveScanTargetID(ctx context.Context, kind ScanKind, runID string) (string, error) {
	runID = strings.TrimSpace(runID)
	if runID == "" {
		return "", pgx.ErrNoRows
	}
	if kind.MemoryOnly {
		if kind.Key == "detected_flow_run" {
			targetID, ok := detectedFlowRuns.scopeTargetID(runID)
			if !ok {
				return "", pgx.ErrNoRows
			}
			return targetID, nil
		}
		return "", pgx.ErrNoRows
	}
	if dbPool == nil || kind.Table == "" {
		return "", pgx.ErrNoRows
	}
	if _, err := uuid.Parse(runID); err != nil {
		return "", pgx.ErrNoRows
	}
	q := fmt.Sprintf(
		`SELECT COALESCE(%s::text, '') FROM %s WHERE %s = $1::uuid LIMIT 1`,
		kind.targetCol(), kind.Table, kind.idCol(),
	)
	var targetID string
	err := dbPool.QueryRow(ctx, q, runID).Scan(&targetID)
	return targetID, err
}

// ResolveAnyScanTargetID searches every non-memory, non-aggregate registered scan table in one UNION ALL query.
// An empty string with a nil error means a matching run exists and has no scope target.
func ResolveAnyScanTargetID(ctx context.Context, runID string) (string, error) {
	if dbPool == nil {
		return "", pgx.ErrNoRows
	}
	runID = strings.TrimSpace(runID)
	if _, err := uuid.Parse(runID); err != nil {
		return "", pgx.ErrNoRows
	}
	var targetID string
	err := dbPool.QueryRow(ctx, resolveAnyScanQuery, runID).Scan(&targetID)
	return targetID, err
}
