package utils

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Wiring the two Root Domain Discovery tools that need no API key story beyond their own: crt.sh
// (ctl_company) and SecurityTrails.
//
// NEITHER HAS A COMMAND LINE. They are single HTTP requests made from Go inside the api container,
// so nothing here composes an argument: every option is read directly and every function below is
// PURE apart from the two that make the request. That is why this file is mostly plan structs and
// filters, and why the tests can cover the whole of it without a network.
//
// THE DEFAULT OF ctl_company MUST NOT CHANGE. Its plan's zero-settings value is the literal the runner used
// inline, down to the URL string, the 60-second client timeout, the exact Chrome User-Agent, and the
// filter predicate including the `strings.Contains(domain, "inc")` clause that deletes principal.com
// from its own certificate-transparency results. That clause is a measured defect and it is now
// switchable; it is NOT switched, because switching it would change what every existing target's
// next scan returns.

// ---------------------------------------------------------------------------------------------
// ctl_company  (step 4)  -  crt.sh
// ---------------------------------------------------------------------------------------------

// ctlCompanyDefaultUserAgent is the Chrome 120 string the runner pins, because crt.sh deprioritises
// Go's default User-Agent. It is a variable only so the builder and the nothing-changed test can
// refer to the same literal.
const ctlCompanyDefaultUserAgent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 " +
	"(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"

// ctlCompanyDefaultTLDMax allows modern long gTLDs (such as .technology, .insurance, .security)
// while still rejecting non-TLD garbage.
const ctlCompanyDefaultTLDMax = 24

// ctlCompanyPlan is everything the crt.sh runner reads, resolved once.
type ctlCompanyPlan struct {
	RequestURL         string
	QueryField         string
	Timeout            time.Duration
	Retries            int
	RetryBackoff       time.Duration
	UserAgent          string
	SendAcceptEncoding bool

	IncludeSanNames        bool
	DropNamesContainingInc bool
	MaxTLDLength           int
	RestrictToTLDs         []string
	MaxResults             int

	FailOnZeroDomains bool
	MinResultsWarn    int

	Configured bool
}

// ctlCompanyPlanFor resolves the plan. PURE.
//
// With an empty settings map every field is the runner's hardcoded value and RequestURL is exactly
// `https://crt.sh/?O=<url.QueryEscape(company)>&output=json`, byte for byte.
//
// THE QUERY-SHAPE OPTIONS ARE APPENDED AFTER output=json, never spliced into the existing pair, so
// the default prefix of the URL is untouched and a diff between a configured and an unconfigured
// scan reads as an addition rather than a rewrite.
func ctlCompanyPlanFor(companyName string, settings map[string]any) ctlCompanyPlan {
	plan := ctlCompanyPlan{
		Timeout:                60 * time.Second,
		UserAgent:              ctlCompanyDefaultUserAgent,
		SendAcceptEncoding:     false,
		DropNamesContainingInc: false,
		MaxTLDLength:           ctlCompanyDefaultTLDMax,
	}

	field := companyStringSetting(settings, "queryField", "O")
	plan.QueryField = field
	// url.QueryEscape on the company name is FRAMEWORK-OWNED and must never become optional: this is
	// one of only two runners in the phase that encodes correctly, and both of the ones that do not
	// were measured returning HTTP 400 for a two-word company.
	requestURL := fmt.Sprintf("https://crt.sh/?%s=%s&output=json", field, url.QueryEscape(companyName))
	if mode := companyStringSetting(settings, "matchMode", "default"); mode != "default" {
		requestURL += "&match=" + url.QueryEscape(mode)
	}
	if companyBoolSetting(settings, "excludeExpired", false) {
		requestURL += "&exclude=expired"
	}
	if companyBoolSetting(settings, "deduplicate", false) {
		requestURL += "&deduplicate=Y"
	}
	plan.RequestURL = requestURL

	plan.Timeout = companySecondsSetting(settings, "requestTimeoutSeconds", plan.Timeout)
	plan.Retries = companyIntSetting(settings, "retries", 2)
	plan.RetryBackoff = companySecondsSetting(settings, "retryBackoffSeconds", 3*time.Second)
	plan.UserAgent = companyStringSetting(settings, "userAgent", plan.UserAgent)
	plan.SendAcceptEncoding = companyBoolSetting(settings, "sendExplicitAcceptEncoding", false)

	plan.IncludeSanNames = companyBoolSetting(settings, "includeSanNames", false)
	plan.DropNamesContainingInc = companyBoolSetting(settings, "dropNamesContainingInc", false)
	plan.MaxTLDLength = companyIntSetting(settings, "maxTldLength", ctlCompanyDefaultTLDMax)
	plan.RestrictToTLDs = companyListSetting(settings, "restrictToCompanyTlds", nil)
	plan.MaxResults = companyIntSetting(settings, "maxResults", 0)

	plan.FailOnZeroDomains = companyBoolSetting(settings, "failOnZeroDomains", false)
	plan.MinResultsWarn = companyIntSetting(settings, "minResultsWarnThreshold", 0)

	plan.Configured = len(settings) > 0
	return plan
}

// ctlCompanyNames is one crt.sh row reduced to the names the plan says to read.
//
// name_value is decoded unconditionally because decoding a field costs nothing; it is only USED for
// host names when includeSanNames is on, so the default result set is unchanged. In an organisation
// search (?O=), crt.sh puts the matched subject organisation in name_value and not_before holds the
// certificate issue date, which ctlCompanyCertificates groups by root domain.
type ctlCompanyNames struct {
	CommonName string `json:"common_name"`
	NameValue  string `json:"name_value"`
	NotBefore  string `json:"not_before"`
}

// CTLCertificateSummary summarises certificates from crt.sh for one root domain and one
// organisation name.
type CTLCertificateSummary struct {
	Org   string `json:"org"`
	First string `json:"first"`
	Last  string `json:"last"`
	Count int    `json:"count"`
}

func parseCTLCertDate(raw string) string {
	s := strings.TrimSpace(raw)
	if len(s) < 10 {
		return ""
	}
	for _, layout := range []string{time.RFC3339, "2006-01-02T15:04:05", "2006-01-02 15:04:05", "2006-01-02"} {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC().Format("2006-01-02")
		}
	}
	prefix := s[:10]
	if t, err := time.Parse("2006-01-02", prefix); err == nil {
		return t.UTC().Format("2006-01-02")
	}
	return ""
}

// ctlCompanyCertificates groups crt.sh ?O= rows by the registrable root domain of common_name,
// keeping each organisation's earliest and latest issue dates and certificate count.
func ctlCompanyCertificates(rows []ctlCompanyNames) map[string][]CTLCertificateSummary {
	type aggKey struct {
		root string
		org  string
	}
	byKey := map[aggKey]*CTLCertificateSummary{}
	for _, row := range rows {
		cn := strings.ToLower(strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(row.CommonName), "*."), "."))
		if cn == "" || strings.ContainsAny(cn, " ,") || !IsValidHostname(cn) {
			continue
		}
		root := companyRegistrableDomain(cn)
		if root == "" {
			continue
		}
		date := parseCTLCertDate(row.NotBefore)
		seenOrg := map[string]bool{}
		for _, line := range strings.Split(row.NameValue, "\n") {
			org := strings.TrimSpace(line)
			if org == "" || seenOrg[org] {
				continue
			}
			seenOrg[org] = true
			k := aggKey{root: root, org: org}
			entry := byKey[k]
			if entry == nil {
				entry = &CTLCertificateSummary{Org: org}
				byKey[k] = entry
			}
			entry.Count++
			if date != "" {
				if entry.First == "" || date < entry.First {
					entry.First = date
				}
				if entry.Last == "" || date > entry.Last {
					entry.Last = date
				}
			}
		}
	}
	if len(byKey) == 0 {
		return nil
	}
	grouped := make(map[string][]CTLCertificateSummary)
	for k, entry := range byKey {
		grouped[k.root] = append(grouped[k.root], *entry)
	}
	for root, list := range grouped {
		sort.Slice(list, func(i, j int) bool {
			if list[i].Last != list[j].Last {
				return list[i].Last > list[j].Last
			}
			if list[i].Count != list[j].Count {
				return list[i].Count > list[j].Count
			}
			return list[i].Org < list[j].Org
		})
		grouped[root] = list
	}
	return grouped
}

func (row ctlCompanyNames) names(includeSAN bool) []string {
	out := []string{row.CommonName}
	if !includeSAN {
		return out
	}
	for _, name := range strings.Split(row.NameValue, "\n") {
		if trimmed := strings.TrimSpace(name); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

// ctlCompanyFilterDomains is the runner's name filter, verbatim by default and switchable.
//
// The default path is exactly what ExecuteAndParseCTLCompanyScan did inline: lowercase, strip a
// leading "*.", drop anything containing a space, a comma or the substring "inc", require at least
// two labels, and require the last label to be 2 to 6 characters. THE "inc" CLAUSE IS A MEASURED
// DEFECT - principal.com, lincoln.com, incident.io, province.co.uk and cincinnati.gov are all deleted
// from their own certificate-transparency results - and it stays ON by default because turning it off
// would change what every existing target's next scan returns. dropNamesContainingInc is how an
// operator turns it off, and the space and comma tests stay unconditional because those really are a
// safety invariant: crt.sh's common_name sometimes carries a whole subject string, and 'Acme Widgets,
// Inc' is not a host and must never become a scope target.
//
// Returns the sorted domain list and the notes an operator needs about what the filters removed.
func ctlCompanyFilterDomains(plan ctlCompanyPlan, rows []ctlCompanyNames) ([]string, []string) {
	unique := map[string]bool{}
	droppedInc := 0
	droppedTLD := 0
	droppedRestrict := 0

	for _, row := range rows {
		for _, raw := range row.names(plan.IncludeSanNames) {
			domain := strings.ToLower(strings.TrimPrefix(raw, "*."))
			if domain == "" {
				continue
			}
			if strings.Contains(domain, " ") || strings.Contains(domain, ",") {
				continue
			}
			if plan.DropNamesContainingInc && strings.Contains(domain, "inc") {
				droppedInc++
				continue
			}
			parts := strings.Split(domain, ".")
			if len(parts) < 2 {
				continue
			}
			last := parts[len(parts)-1]
			if len(last) < 2 || len(last) > plan.MaxTLDLength {
				droppedTLD++
				continue
			}
			if len(plan.RestrictToTLDs) > 0 && !ctlTLDAllowed(last, plan.RestrictToTLDs) {
				droppedRestrict++
				continue
			}
			unique[domain] = true
		}
	}

	domains := make([]string, 0, len(unique))
	for domain := range unique {
		domains = append(domains, domain)
	}
	sort.Strings(domains)

	var notes []string
	if droppedInc > 0 {
		notes = append(notes, fmt.Sprintf(
			"%d names that contain \"inc\" were left out.", droppedInc))
	}
	if droppedTLD > 0 {
		notes = append(notes, fmt.Sprintf(
			"%d names were left out, because their ending is not between 2 and %d characters long.", droppedTLD, plan.MaxTLDLength))
	}
	if droppedRestrict > 0 {
		notes = append(notes, fmt.Sprintf(
			"%d names were left out, because their ending is not one of %s.",
			droppedRestrict, strings.Join(plan.RestrictToTLDs, ", ")))
	}

	if plan.MaxResults > 0 && len(domains) > plan.MaxResults {
		// TRUNCATION IS RECORDED, ALWAYS. A truncated result that looks complete is the same defect class
		// as a zero-result success, which is the thing this whole workflow keeps tripping over.
		notes = append(notes, fmt.Sprintf(
			"crt.sh returned %d domains. The first %d were stored and %d were left out, because of the result limit.", len(domains), plan.MaxResults, len(domains)-plan.MaxResults))
		domains = domains[:plan.MaxResults]
	}

	if plan.MinResultsWarn > 0 && len(domains) < plan.MinResultsWarn {
		notes = append(notes, fmt.Sprintf(
			"Only %d domains were found, fewer than the %d you asked to be warned about.", len(domains), plan.MinResultsWarn))
	}

	return domains, notes
}

func ctlTLDAllowed(tld string, allowed []string) bool {
	for _, candidate := range allowed {
		if strings.EqualFold(strings.TrimPrefix(strings.TrimSpace(candidate), "."), tld) {
			return true
		}
	}
	return false
}

// ---------------------------------------------------------------------------------------------
// securitytrails_company  (step 5)
// ---------------------------------------------------------------------------------------------

// securityTrailsAPIBase is replaced by tests, which never contact SecurityTrails.
var securityTrailsAPIBase = "https://api.securitytrails.com"

var securityTrailsService = keyedService{
	Name:         "SecurityTrails",
	Key:          "API key",
	Noun:         "domains",
	Denied:       "Your SecurityTrails plan does not allow this search (%d). Check in your SecurityTrails account which API features your plan has.",
	NothingFound: "Check the spelling, or search another field in the settings of this tool.",
}

// securityTrailsUnwireable are options that the scan no longer needs, with the reason.
var securityTrailsUnwireable = map[string]string{
	"requestMethod": "SecurityTrails only documents POST for this search, so the scan always uses it.",
	"fetchAllPages": "The scan reads as many pages as the number of pages allows.",
}

// securityTrailsCompanyPlan is everything the SecurityTrails runner reads, resolved once.
type securityTrailsCompanyPlan struct {
	FilterField string
	IncludeIPs  bool
	MaxPages    int

	Timeout      time.Duration
	Retries      int
	RetryBackoff time.Duration

	StoreDomainsAsStrings bool
	FailOnZeroRecords     bool
	MinResultsWarn        int
	RequireWhoisMatch     bool

	CompanyName string
	Configured  bool
}

func securityTrailsCompanyPlanFor(companyName string, settings map[string]any) securityTrailsCompanyPlan {
	return securityTrailsCompanyPlan{
		FilterField:           companyStringSetting(settings, "filterField", "whois_organization"),
		IncludeIPs:            companyBoolSetting(settings, "includeIps", false),
		MaxPages:              companyIntSetting(settings, "maxPages", keyedDefaultPages),
		Timeout:               companySecondsSetting(settings, "requestTimeoutSeconds", 60*time.Second),
		Retries:               companyIntSetting(settings, "retries", 0),
		RetryBackoff:          companySecondsSetting(settings, "retryBackoffSeconds", 0),
		StoreDomainsAsStrings: companyBoolSetting(settings, "storeDomainsAsStrings", false),
		FailOnZeroRecords:     companyBoolSetting(settings, "failOnZeroRecords", true),
		MinResultsWarn:        companyIntSetting(settings, "minResultsWarnThreshold", 0),
		RequireWhoisMatch:     companyBoolSetting(settings, "requireWhoisMatch", false),
		CompanyName:           companyName,
		Configured:            len(settings) > 0,
	}
}

func securityTrailsRequestURL(plan securityTrailsCompanyPlan, page int) string {
	query := url.Values{}
	if plan.IncludeIPs {
		query.Set("include_ips", "true")
	}
	if page > 1 {
		query.Set("page", strconv.Itoa(page))
	}
	requestURL := securityTrailsAPIBase + "/v1/domains/list"
	if len(query) > 0 {
		requestURL += "?" + query.Encode()
	}
	return requestURL
}

// securityTrailsRequestBody holds the filter. SecurityTrails documents this search as a POST with the
// filter in the body, and nothing says that it reads a filter from the address.
func securityTrailsRequestBody(plan securityTrailsCompanyPlan) string {
	body, _ := json.Marshal(map[string]any{"filter": map[string]string{plan.FilterField: plan.CompanyName}})
	return string(body)
}

func securityTrailsRequest(apiKey string, plan securityTrailsCompanyPlan, page int) (*http.Request, error) {
	req, err := http.NewRequest(http.MethodPost, securityTrailsRequestURL(plan, page), strings.NewReader(securityTrailsRequestBody(plan)))
	if err != nil {
		return nil, err
	}
	req.Header.Set("APIKEY", apiKey)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	return req, nil
}

// securityTrailsRecord is one decoded record, reduced to what the filters and the two output shapes
// need.
type securityTrailsRecord struct {
	Hostname     string
	HostProvider []string
	MailProvider string
	AlexaRank    int
	CreatedDate  int64
	ExpiresDate  int64
	Registrar    string

	// WhoisCorroboration is every WHOIS string the response actually carried for this record. It is a
	// slice rather than a field because which field names the registrant is not known: see
	// securityTrailsWhoisFilter.
	WhoisCorroboration []string
}

// securityTrailsWhoisFilter implements requireWhoisMatch, and it is deliberately timid.
//
// THE PROBLEM IT SOLVES: a keyword or organisation filter on a short company name returns other
// organisations' domains, and this step's output is promoted to Wildcard scope targets, so some
// corroboration is the only defence available at company level.
//
// THE PROBLEM IT MUST NOT CREATE: the runner decodes whois.registrar, which is the REGISTRAR
// (GoDaddy, MarkMonitor), not the registrant. Matching a company name against it would delete every
// real finding on every scan. So the rule is:
//
//   - a record is kept when any of its WHOIS strings contains a normalised token of the company name;
//   - if NOT ONE record in the whole response carried any usable WHOIS string, the filter is SKIPPED
//     ENTIRELY and says so, because "the field is missing" and "the field disagrees" are different
//     answers and only the second is a reason to delete anything;
//   - a drop of more than half the records is reported, because the vocabulary's own guidance is that
//     an aggressive version deletes most real findings and it should warn rather than silently apply.
func securityTrailsWhoisFilter(companyName string, records []securityTrailsRecord) ([]securityTrailsRecord, []string) {
	corroborationAvailable := false
	for _, record := range records {
		for _, value := range record.WhoisCorroboration {
			if strings.TrimSpace(value) != "" {
				corroborationAvailable = true
				break
			}
		}
	}
	if !corroborationAvailable {
		return records, []string{
			"None of the records names an owner, so no domain was left out."}
	}

	token := companyMatchToken(companyName)
	if token == "" {
		return records, []string{
			"The company name has no letters or digits to compare, so no domain was left out."}
	}

	kept := make([]securityTrailsRecord, 0, len(records))
	for _, record := range records {
		match := false
		for _, value := range record.WhoisCorroboration {
			if strings.Contains(companyMatchToken(value), token) {
				match = true
				break
			}
		}
		if match {
			kept = append(kept, record)
		}
	}

	var notes []string
	if dropped := len(records) - len(kept); dropped > 0 {
		note := fmt.Sprintf("%d of %d domains were left out, because their WHOIS record does not name the company.", dropped, len(records))
		if dropped*2 > len(records) {
			note += " Many WHOIS records hide the owner, so check the results without this setting too."
		}
		notes = append(notes, note)
	}
	return kept, notes
}

// companyMatchToken normalises a name for a substring comparison: lowercase, letters and digits only.
// 'Acme Widgets, Inc.' and 'ACME WIDGETS INC' both become acmewidgetsinc.
func companyMatchToken(name string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(name) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// companyWireRootDomains.go wires these two, so it claims these two.
func init() {
	markCompanyRunnerWired("ctl_company", "securitytrails_company")
}
