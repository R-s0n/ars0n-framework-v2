package utils

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Wiring the three keyed Root Domain Discovery tools: GitHub Recon, Shodan and Censys.
//
// WHAT THIS PHASE PRODUCES IS PROMOTED TO WILDCARD SCOPE TARGETS, which is why so much of what is
// wired here is about PRECISION rather than throughput. The measured examples are not hypothetical:
// shodan's two-label reduction turns www.acme.co.uk into "co.uk", and github-recon's own diagnostic
// output yields docs.github.com as a company root domain. A name that reaches the consolidated list
// can be turned into a subdomain enumeration against somebody else's estate.
//
// THE FOUR GITHUB OPTIONS THAT LIVE INSIDE THE VENDORED PYTHON SCRIPT ARE NOT WIRED. maxSearchPages,
// concurrentFetches, searchApiTimeoutSeconds and rawFetchTimeoutSeconds are hardcoded in
// github-endpoints.py, which the Dockerfile clones UNPINNED at image build time, so any local patch is
// lost on the next rebuild. They are saveable and they cannot be honoured, so the runner says so on the
// scan row rather than accepting them in silence. That is the whole reason companyUnwireableNotes exists.

// companyUnwireableNotes turns a per-tool table of "stored but cannot be honoured" options into the
// sentences a runner puts on the scan record.
//
// A setting that saves cleanly and does nothing is the exact defect this whole feature exists to
// remove, so where a runner genuinely cannot honour something it has to SAY SO at the moment it runs,
// with the reason. The tables live beside the wiring that would otherwise have honoured them.
func companyUnwireableNotes(unwireable map[string]string, settings map[string]any) []string {
	keys := make([]string, 0, len(unwireable))
	for key := range unwireable {
		if _, set := settings[key]; set {
			keys = append(keys, key)
		}
	}
	sort.Strings(keys)
	notes := make([]string, 0, len(keys))
	for _, key := range keys {
		notes = append(notes, key+" was left out. "+unwireable[key])
	}
	return notes
}

// ---------------------------------------------------------------------------------------------
// github_recon  (step 6)
// ---------------------------------------------------------------------------------------------

// githubReconUnwireable are the options this runner cannot honour, with the reason each one is
// beyond its reach. Every one of them is a value inside the vendored script rather than a flag on it.
var githubReconUnwireable = map[string]string{
	"maxSearchPages":          "The search script always reads the first page of results.",
	"concurrentFetches":       "The search script always downloads 30 files at a time.",
	"searchApiTimeoutSeconds": "The search script always waits up to 5 seconds for GitHub.",
	"rawFetchTimeoutSeconds":  "The search script always waits up to 5 seconds for a file.",
}

// githubReconDefaultFileExtensions is the list of suffixes that make a name a file.
//
// MEASURED FALSE POSITIVES, kept anyway because removing them would change what every existing target
// stores: .md, .py, .zip and .mov are all real top-level domains, so acme.md, tienda.acme.py and
// files.acme.zip are discarded as "files". fileExtensionFilter is how an operator overrides the list;
// the correct fix is a public-suffix test rather than an extension list, and that is a bigger change.
func githubReconDefaultFileExtensions() []string {
	return []string{
		".png", ".jpg", ".jpeg", ".gif", ".bmp", ".svg", ".ico", ".webp", // Images
		".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", // Documents
		".js", ".css", ".html", ".htm", ".xml", ".json", ".yaml", ".yml", // Web files
		".zip", ".rar", ".tar", ".gz", ".7z", // Archives
		".mp4", ".avi", ".mov", ".mp3", ".wav", // Media
		".txt", ".log", ".md", ".readme", // Text files
		".php", ".asp", ".aspx", ".ashx", ".asmx", ".jsp", ".jspx", ".cfm", ".py", ".rb", ".go", ".java", // Code files
	}
}

// githubReconPlan is everything the GitHub Recon runner reads, resolved once.
type githubReconPlan struct {
	Script      string
	ScriptPath  string
	Seed        string
	SeedMode    string
	ScanTimeout time.Duration

	ExcludeDomainSuffixes []string
	FileExtensions        []string
	ReduceToRegistrable   bool
	FailOnZeroDomains     bool
	Extended              bool

	Configured bool
	Notes      []string
}

// githubReconAlphanumericSeed is the transformation the runner has always applied: lowercase, remove
// spaces, then remove every non-alphanumeric character.
//
// MEASURED AND IT IS THIS TOOL'S HEADLINE DEFECT. The script feeds -d to tldextract and builds the
// GitHub code-search query as "<domain>.<suffix>", so `-d acmeinc` produces the literal search
// `"acmeinc."` - the token followed by a stray full stop, because tldextract returns an empty suffix
// and the script joins with a dot. Reproduced in the container. It is still the DEFAULT, because
// changing it changes what every existing target searches for.
func githubReconAlphanumericSeed(companyName string) string {
	lowered := strings.ToLower(companyName)
	lowered = strings.ReplaceAll(lowered, " ", "")
	return regexp.MustCompile(`[^a-zA-Z0-9]`).ReplaceAllString(lowered, "")
}

// githubReconPlanFor resolves the plan. PURE: the caller supplies any root domain it managed to find,
// so the seed decision is testable without a database.
func githubReconPlanFor(companyName, scopeRootDomain string, settings map[string]any) githubReconPlan {
	plan := githubReconPlan{
		Script:                companyStringSetting(settings, "script", "github-endpoints.py"),
		SeedMode:              companyStringSetting(settings, "searchSeedMode", "alphanumericStrip"),
		ScanTimeout:           companySecondsSetting(settings, "scanTimeoutSeconds", 120*time.Second),
		FileExtensions:        companyListSetting(settings, "fileExtensionFilter", githubReconDefaultFileExtensions()),
		ExcludeDomainSuffixes: companyListSetting(settings, "excludeDomainSuffixes", nil),
		ReduceToRegistrable:   companyBoolSetting(settings, "reduceToRegistrableDomain", false),
		FailOnZeroDomains:     companyBoolSetting(settings, "failOnZeroDomains", true),
		Extended:              companyBoolSetting(settings, "extendedNameMatch", false),
		Configured:            len(settings) > 0,
	}
	plan.ScriptPath = "/app/github-search/" + plan.Script

	switch plan.SeedMode {
	case "companyNameVerbatim":
		plan.Seed = strings.TrimSpace(companyName)
		plan.Notes = append(plan.Notes, "The search used the company name exactly as you entered it.")
	case "rootDomainFromScope":
		if root := strings.TrimSpace(scopeRootDomain); root != "" {
			plan.Seed = strings.ToLower(root)
			plan.Notes = append(plan.Notes, "The search used the root domain "+plan.Seed+".")
		} else {
			plan.Seed = githubReconAlphanumericSeed(companyName)
			plan.Notes = append(plan.Notes, "There is no consolidated root domain yet, so the search used "+plan.Seed+". Run the other root domain steps first and consolidate their results.")
		}
	default:
		plan.Seed = githubReconAlphanumericSeed(companyName)
	}

	if plan.Script == "github-subdomains.py" {
		plan.Notes = append(plan.Notes, "The search used github-subdomains.py, which returns host names only.")
	}
	return plan
}

// githubReconSearchTerm is what both scripts search GitHub for: the registrable domain of the seed in
// quotes. They write a seed without a dot as "name.", and with -e they leave the ending out.
func githubReconSearchTerm(plan githubReconPlan) string {
	name, ending := plan.Seed, ""
	if root := companyRegistrableDomain(plan.Seed); root != "" {
		name, ending, _ = strings.Cut(root, ".")
	}
	if plan.Extended {
		return `"` + name + `"`
	}
	return `"` + name + "." + ending + `"`
}

// githubReconBaseArity: -d and -t both take a value. Listing them matters even though both are
// framework-owned, because without their arity the walk would treat the seed and the PAT as tokens in
// flag position.
var githubReconBaseArity = map[string]int{
	"-d": 1,
	"-t": 1,
}

// githubReconCommandArgs builds the argv for the docker exec.
//
// With no stored settings this is token for token what ExecuteGitHubReconScan built inline:
//
//	docker exec ars0n-framework-v2-github-recon-1 python3 -u /app/github-search/github-endpoints.py -d <seed> -t <token>
func githubReconCommandArgs(plan githubReconPlan, apiKey string, tool CompanyTool,
	settings map[string]any) ([]string, []string) {
	base := []string{
		"docker", "exec", "ars0n-framework-v2-github-recon-1",
		"python3", "-u", plan.ScriptPath,
		"-d", plan.Seed,
		"-t", apiKey,
	}
	overlay := companyOverlay{
		tool:      tool,
		settings:  settings,
		baseArity: githubReconBaseArity,
	}
	return overlay.apply(base)
}

// dottedNameRegex finds whole names in a URL. A name is judged as a whole: the first three parts of
// vnd.acme.report.v1 look like a domain, but the name isn't one.
var dottedNameRegex = regexp.MustCompile(`[a-zA-Z0-9.\-]+`)

var percentEscapeRegex = regexp.MustCompile(`%[2-7][0-9a-fA-F]`)

// percentDecoded undoes the percent encoding of printable characters, also of a URL inside a URL inside a
// URL. Without it the name in https%3A%2F%2Fwww.example.com reads as 2fwww.example.com.
func percentDecoded(line string) string {
	for range 3 {
		decoded := percentEscapeRegex.ReplaceAllStringFunc(line, func(escape string) string {
			char, _ := strconv.ParseUint(escape[1:], 16, 8)
			return string(rune(char))
		})
		if decoded == line {
			break
		}
		line = decoded
	}
	return line
}

// githubReconExtractDomains is the runner's post-filter, verbatim by default and switchable.
//
// A line that is itself a valid domain is accepted, otherwise every whole name in it is checked. A name
// that ends in one of the file suffixes is a file. That goes for the name and not for the line: the address
// of a picture still names the host that serves it.
//
// ONE DELIBERATE DEVIATION FROM THE ORIGINAL: the returned list is SORTED. The original built its
// slice by ranging a map, so the order of the stored array was Go's randomised map iteration order -
// different on every run for the same input. Nothing can depend on that, and a stable order is what
// makes a scan-to-scan diff mean anything.
func githubReconExtractDomains(plan githubReconPlan, stdout string) ([]string, []string) {
	domainRegex := regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?)*\.[a-zA-Z]{2,}$`)

	isFileExtension := func(s string) bool {
		s = strings.ToLower(s)
		for _, ext := range plan.FileExtensions {
			if strings.HasSuffix(s, ext) {
				return true
			}
		}
		return false
	}

	domainMap := map[string]bool{}
	excluded := 0
	keep := func(domain string) {
		domain = strings.ToLower(domain)
		if len(plan.ExcludeDomainSuffixes) > 0 && companyHasSuffix(domain, plan.ExcludeDomainSuffixes) {
			excluded++
			return
		}
		if plan.ReduceToRegistrable {
			// PUBLIC-SUFFIX AWARE, and it has to be: reducing www.acme.co.uk to "co.uk" would put a public
			// suffix into the company's root-domain list, and the UI offers to promote that into a
			// Wildcard scope target. companyRegistrableDomain returns "" for a bare public suffix rather
			// than returning the suffix.
			reduced := companyRegistrableDomain(domain)
			if reduced == "" {
				return
			}
			domain = reduced
			if len(plan.ExcludeDomainSuffixes) > 0 && companyHasSuffix(domain, plan.ExcludeDomainSuffixes) {
				excluded++
				return
			}
		}
		domainMap[domain] = true
	}

	lines := strings.Split(stdout, "\n")
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if domainRegex.MatchString(line) {
			if !isFileExtension(line) {
				keep(line)
			}
			continue
		}
		for _, name := range dottedNameRegex.FindAllString(percentDecoded(line), -1) {
			candidate := strings.TrimPrefix(strings.ToLower(strings.Trim(name, ".-")), "www.")
			if !isFileExtension(candidate) && domainRegex.MatchString(candidate) {
				keep(candidate)
			}
		}
	}

	domains := make([]string, 0, len(domainMap))
	for domain := range domainMap {
		domains = append(domains, domain)
	}
	sort.Strings(domains)

	var notes []string
	if excluded > 0 {
		notes = append(notes, fmt.Sprintf(
			"%d domains were left out, because they are on your list of domains to leave out.", excluded))
	}
	if plan.ReduceToRegistrable {
		notes = append(notes, "Only root domains were stored, such as example.com for api.example.com.")
	}
	return domains, notes
}

// githubReconRedactToken removes a GitHub Personal Access Token from a command string before it is
// written to the database.
//
// The token is passed as an argv element to `docker exec`, so it is visible in the container's
// process list for the duration of the scan - that part is a runner change nobody has made - and it
// was ALSO being written verbatim into github_recon_scans.command by the error path. The second half
// is fixed here. The executed command is unchanged; only the stored copy is redacted.
//
// Guarded against an empty key so it can never turn a command string into a wall of REDACTED.
func githubReconRedactToken(command, apiKey string) string {
	if strings.TrimSpace(apiKey) == "" {
		return command
	}
	return strings.ReplaceAll(command, apiKey, "REDACTED-GITHUB-TOKEN")
}

// companyFirstConsolidatedRootDomain answers "does this company have a root domain yet".
//
// Used only by searchSeedMode rootDomainFromScope. It is a READ of the consolidated list, never a
// write, and an empty answer is normal at this phase of the workflow rather than an error - which is
// exactly why the seed falls back with a note instead of failing.
func companyFirstConsolidatedRootDomain(ctx context.Context, scopeTargetID string) string {
	if dbPool == nil || strings.TrimSpace(scopeTargetID) == "" {
		return ""
	}
	var domain string
	err := dbPool.QueryRow(ctx,
		`SELECT domain FROM consolidated_company_domains WHERE scope_target_id = $1 ORDER BY domain ASC LIMIT 1`,
		scopeTargetID).Scan(&domain)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(domain)
}

// ---------------------------------------------------------------------------------------------
// shodan_company  (step 7)
// ---------------------------------------------------------------------------------------------

// shodanCompanyQueryTemplates is the four queries the runner has always sent, in the order it has
// always sent them. The ORDER is part of the byte-identical guarantee and is applied canonically
// regardless of the order an operator lists them in, so the same selection always produces the same
// request sequence.
var shodanCompanyQueryTemplates = []struct {
	Key      string
	How      string
	Template string
}{
	{"ssl.cert.subject.O", "certificate", `ssl.cert.subject.O:"%s"`},
	{"http.title", "title", `http.title:"%s"`},
	{"http.html", "words", `http.html:"%s"`},
	{"org", "network", `org:"%s"`},
}

func shodanHowForQuery(query string) string {
	low := strings.ToLower(strings.TrimSpace(query))
	switch {
	case strings.HasPrefix(low, "ssl.cert") || strings.Contains(low, "ssl.cert.subject"):
		return "certificate"
	case strings.HasPrefix(low, "org:") || strings.HasPrefix(low, "net:") || strings.HasPrefix(low, "asn:"):
		return "network"
	case strings.HasPrefix(low, "http.title:"):
		return "title"
	case strings.HasPrefix(low, "http.html:"):
		return "words"
	default:
		return "words"
	}
}

// shodanCompanySourceFields is the four places a match can yield a name, in the order the runner
// reads them.
var shodanCompanySourceFields = []string{"ssl.cert.subject.CN", "ssl.cert.names", "hostnames", "http.host"}

// shodanCompanyPlan is everything the Shodan runner reads, resolved once.
type shodanCompanyPlan struct {
	Queries    []string
	QueryKinds []string
	MaxPages   int
	Delay      time.Duration
	Timeout    time.Duration
	Retries    int

	FailWhenAllQueriesFail bool
	TreatRateLimitAsError  bool

	PublicSuffixAware      bool
	KeepFullHostnames      bool
	ExcludeHostingSuffixes []string
	SourceFields           map[string]bool

	Configured bool
}

func shodanCompanyPlanFor(companyName string, settings map[string]any) shodanCompanyPlan {
	enabled := companyListSetting(settings, "enabledQueries", nil)
	enabledSet := map[string]bool{}
	for _, key := range enabled {
		enabledSet[strings.TrimSpace(key)] = true
	}

	var queries []string
	var queryKinds []string
	for _, template := range shodanCompanyQueryTemplates {
		if len(enabled) > 0 && !enabledSet[template.Key] {
			continue
		}
		queries = append(queries, fmt.Sprintf(template.Template, companyName))
		queryKinds = append(queryKinds, template.How)
	}
	for _, custom := range companyListSetting(settings, "customQueries", nil) {
		queries = append(queries, custom)
		queryKinds = append(queryKinds, shodanHowForQuery(custom))
	}

	fields := companyListSetting(settings, "sourceFields", shodanCompanySourceFields)
	fieldSet := map[string]bool{}
	for _, field := range fields {
		fieldSet[strings.TrimSpace(field)] = true
	}

	return shodanCompanyPlan{
		Queries:                queries,
		QueryKinds:             queryKinds,
		MaxPages:               companyIntSetting(settings, "maxPages", keyedDefaultPages),
		Delay:                  companySecondsSetting(settings, "perQueryDelaySeconds", time.Second),
		Timeout:                companySecondsSetting(settings, "requestTimeoutSeconds", 60*time.Second),
		Retries:                companyIntSetting(settings, "retries", 0),
		FailWhenAllQueriesFail: companyBoolSetting(settings, "failWhenAllQueriesFail", true),
		TreatRateLimitAsError:  companyBoolSetting(settings, "treatRateLimitAsError", false),
		PublicSuffixAware:      companyBoolSetting(settings, "publicSuffixAwareRootDomain", true),
		KeepFullHostnames:      companyBoolSetting(settings, "keepFullHostnames", false),
		ExcludeHostingSuffixes: companyListSetting(settings, "excludeHostingSuffixes", nil),
		SourceFields:           fieldSet,
		Configured:             len(settings) > 0,
	}
}

// shodanAPIBase is replaced by tests, which never contact Shodan.
var shodanAPIBase = "https://api.shodan.io"

var shodanService = keyedService{
	Name:         "Shodan",
	Key:          "API key",
	Noun:         "results",
	Denied:       "Your Shodan plan does not allow this search (%d). Searching needs a Shodan membership or a paid API plan.",
	NothingFound: "Check the spelling, or add your own searches in the settings of this tool.",
}

// shodanCompanyRequestURL builds one page's URL with proper percent-encoding on query and apiKey
// so multi-word company names never send raw spaces on the HTTP request line.
func shodanCompanyRequestURL(apiKey, query string, page int) string {
	requestURL := fmt.Sprintf("%s/shodan/host/search?key=%s&query=%s",
		shodanAPIBase, url.QueryEscape(apiKey), url.QueryEscape(query))
	if page > 1 {
		requestURL += fmt.Sprintf("&page=%d", page)
	}
	return requestURL
}

// shodanCompanyNames reduces one raw name to the entries it should contribute.
//
// The default is exactly extractRootDomain: the last two labels, always, which was MEASURED turning
// www.acme.co.uk into "co.uk" and acme.s3.amazonaws.com into "amazonaws.com". Both options that fix
// it are off by default, because turning either on changes what an existing target stores.
func shodanCompanyNames(plan shodanCompanyPlan, raw string) []string {
	var out []string
	root := extractRootDomain(raw)
	if plan.PublicSuffixAware {
		// extractRootDomain still does the validation (an IP literal, an underscore, a bad label length),
		// so the public-suffix version reuses it as the gate and only replaces the REDUCTION.
		if root == "" {
			return nil
		}
		root = companyRegistrableDomain(strings.ToLower(strings.TrimPrefix(raw, "*.")))
	}
	if root != "" && !companyHasSuffix(root, plan.ExcludeHostingSuffixes) {
		out = append(out, root)
	}
	if plan.KeepFullHostnames {
		full := strings.ToLower(strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(raw), "*."), "."))
		if full != "" && full != root && extractRootDomain(full) != "" &&
			!companyHasSuffix(full, plan.ExcludeHostingSuffixes) {
			out = append(out, full)
		}
	}
	return out
}

func (p shodanCompanyPlan) harvests(field string) bool { return p.SourceFields[field] }

// ---------------------------------------------------------------------------------------------
// censys_company  (step 8)
// ---------------------------------------------------------------------------------------------

// censysAPIBase is replaced by tests, which never contact Censys. The Legacy Search API at
// search.censys.io, with its App ID and secret, was switched off on September 30, 2026.
var censysAPIBase = "https://api.platform.censys.io"

var censysService = keyedService{
	Name: "Censys",
	Key:  "access token",
	Noun: "certificates",
	Denied: "Your Censys plan or role does not allow this search (%d). Searching needs a paid plan and, in an organization, the API Access role. " +
		"Check in Settings, API keys, that the organization ID is right, too.",
	NothingFound: "Check the spelling, or search another certificate field in the settings of this tool.",
}

// censysCompanyUnwireable are options from the time of the Legacy Search API that have no meaning any more.
var censysCompanyUnwireable = map[string]string{
	"namesFieldPath": "Censys now returns the names of a certificate in one place only.",
}

// censysCompanyPlan is everything the Censys runner reads, resolved once.
type censysCompanyPlan struct {
	SearchField     string
	ExtraQueryTerms string
	PerPage         int
	MaxPages        int

	Timeout      time.Duration
	Retries      int
	RetryBackoff time.Duration
	RateLimit    float64

	IncludeSubjectCommonName bool
	ReduceToRegistrable      bool
	RestrictToScopeSuffixes  []string
	FailOnZeroDomains        bool

	CompanyName string
	Configured  bool
}

func censysCompanyPlanFor(companyName string, settings map[string]any) censysCompanyPlan {
	return censysCompanyPlan{
		SearchField:              companyStringSetting(settings, "searchField", "parsed.subject.organization"),
		ExtraQueryTerms:          companyStringSetting(settings, "extraQueryTerms", ""),
		PerPage:                  companyIntSetting(settings, "perPage", 100),
		MaxPages:                 companyIntSetting(settings, "maxPages", keyedDefaultPages),
		Timeout:                  companySecondsSetting(settings, "requestTimeoutSeconds", 60*time.Second),
		Retries:                  companyIntSetting(settings, "retries", 0),
		RetryBackoff:             companySecondsSetting(settings, "retryBackoffSeconds", 0),
		RateLimit:                companyFloatSetting(settings, "rateLimitPerSecond", 0),
		IncludeSubjectCommonName: companyBoolSetting(settings, "includeSubjectCommonName", false),
		ReduceToRegistrable:      companyBoolSetting(settings, "reduceToRegistrableDomain", false),
		RestrictToScopeSuffixes:  companyListSetting(settings, "restrictToScopeSuffixes", nil),
		FailOnZeroDomains:        companyBoolSetting(settings, "failOnZeroDomains", true),
		CompanyName:              companyName,
		Configured:               len(settings) > 0,
	}
}

// censysCompanyQuery writes the search in the Censys Query Language, where the fields of a certificate
// start with "cert.".
func censysCompanyQuery(plan censysCompanyPlan) string {
	query := "cert." + plan.SearchField + ": " + censysQuote(plan.CompanyName)
	// A host name has no spaces, and ":" only finds whole labels of it, so names are searched by pattern.
	if token := companyMatchToken(plan.CompanyName); plan.SearchField == "names" && token != "" {
		query = "cert.names=~" + censysQuote(token)
	}
	if terms := strings.TrimSpace(plan.ExtraQueryTerms); terms != "" {
		query += " and (" + terms + ")"
	}
	return query
}

func censysQuote(text string) string {
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(text) + `"`
}

// censysCompanyRequest builds the request for one page. A page token comes from the page before it.
func censysCompanyRequest(key toolAPIKey, plan censysCompanyPlan, pageToken string) (*http.Request, error) {
	search := map[string]any{"query": censysCompanyQuery(plan), "page_size": plan.PerPage}
	if pageToken != "" {
		search["page_token"] = pageToken
	}
	body, err := json.Marshal(search)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequest(http.MethodPost,
		censysAPIBase+"/v3/global/search/query?organization_id="+url.QueryEscape(key.OrganizationID), bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+key.APIKey)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	return req, nil
}

// censysSearchAnswer is the part of the answer that the scan reads.
type censysSearchAnswer struct {
	Result struct {
		Hits []struct {
			Certificate struct {
				Resource struct {
					Names  flexibleStrings `json:"names"`
					Parsed struct {
						Subject struct {
							CommonName flexibleStrings `json:"common_name"`
						} `json:"subject"`
					} `json:"parsed"`
				} `json:"resource"`
			} `json:"certificate_v1"`
		} `json:"hits"`
		TotalHits     float64 `json:"total_hits"`
		NextPageToken string  `json:"next_page_token"`
	} `json:"result"`
}

// censysCompanyKeep applies the two output filters and returns the name to store, or "".
func censysCompanyKeep(plan censysCompanyPlan, raw string) string {
	name := strings.ToLower(strings.TrimSpace(raw))
	if name == "" {
		return ""
	}
	if plan.ReduceToRegistrable {
		// PUBLIC-SUFFIX AWARE. Copying shodan's two-label reduction here would put "co.uk" and "gov.uk"
		// into the company's root-domain list, which the UI then offers to promote into a Wildcard scope
		// target.
		reduced := companyRegistrableDomain(name)
		if reduced == "" {
			return ""
		}
		name = reduced
	}
	if len(plan.RestrictToScopeSuffixes) > 0 && !companyHasSuffix(name, plan.RestrictToScopeSuffixes) {
		return ""
	}
	return name
}

// companyWireRootDomainsApi.go wires these three, so it claims these three.
func init() {
	markCompanyRunnerWired("github_recon", "shodan_company", "censys_company")
}
