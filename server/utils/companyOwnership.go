package utils

import (
	"encoding/json"
	"fmt"
	"math"
	"net/netip"
	"slices"
	"sort"
	"strings"
)

// Pure ownership classification and priority scoring for Company root domains.
// Nothing in this file touches the network or the database.

// WildcardCandidateSign is one structured piece of evidence for or against ownership.
type WildcardCandidateSign struct {
	Says  string `json:"says"`  // "yes", "no", "neutral"
	Code  string `json:"code"`  // machine code turned into text by client/src/data/investigateWords.js
	Value string `json:"value"` // dynamic fact value (owner name, domain, CIDR, year, etc.)
}

// WildcardCandidateParts breaks down the priority score into its five additive components.
type WildcardCandidateParts struct {
	Names      int `json:"names"`
	TestNames  int `json:"test_names"`
	Forgotten  int `json:"forgotten"`
	EasyToMiss int `json:"easy_to_miss"`
	TryNow     int `json:"try_now"`
}

// WildcardCandidateFront summarises what the single site visit saw on the front page.
type WildcardCandidateFront struct {
	Answer        string `json:"answer"`
	Status        int    `json:"status"`
	Title         string `json:"title"`
	GoesTo        string `json:"goes_to"`
	Empty         bool   `json:"empty,omitempty"`
	SignIn        bool   `json:"sign_in,omitempty"`
	CopyrightYear int    `json:"copyright_year,omitempty"`
}

// WildcardCandidateDomain is one scored, classified consolidated root domain.
type WildcardCandidateDomain struct {
	Domain     string                  `json:"domain"`
	Whose      string                  `json:"whose"` // proven, likely, maybe, was_theirs, none, other, unchecked
	Signs      []WildcardCandidateSign `json:"signs"`
	Points     int                     `json:"points"`
	Parts      WildcardCandidateParts  `json:"parts"`
	NamesBelow int                     `json:"names_below"`
	TestNames  int                     `json:"test_names"`
	Sample     []string                `json:"sample"`
	Front      WildcardCandidateFront  `json:"front"`
	SamePageAs int                     `json:"same_page_as"`
	FoundBy    []string                `json:"found_by"`
	Shodan     []ShodanFoundReason     `json:"shodan"`
	TargetID   *string                 `json:"target_id"`
}

// WildcardCandidateSuggestion is a top root domain suggested from the certificate search.
type WildcardCandidateSuggestion struct {
	Domain string `json:"domain"`
	Names  int    `json:"names"`
}

// WildcardCandidateCounts groups domain counts for the filter tabs.
type WildcardCandidateCounts struct {
	Theirs    int `json:"theirs"`
	Maybe     int `json:"maybe"`
	None      int `json:"none"`
	Other     int `json:"other"`
	Unchecked int `json:"unchecked"`
	All       int `json:"all"`
}

// WildcardCandidateNetworkRange is one consolidated network range used for Rule 2.
type WildcardCandidateNetworkRange struct {
	CIDR         string
	Organization string
}

// WildcardCandidatesInput collects all stored facts needed to classify and score root domains.
type WildcardCandidatesInput struct {
	CompanyName        string
	Confirmed          *InvestigateConfirmed
	Consolidated       []string
	InvestigateResults []InvestigateResult
	CTLRawResult       string
	CTLCertificates    map[string][]CTLCertificateSummary
	NetworkRanges      []WildcardCandidateNetworkRange
	FoundBy            map[string][]string
	ShodanFound        map[string][]ShodanFoundReason
	ExistingTargets    map[string]string // root domain -> accessible Wildcard target ID
	NowYear            int
}

// WildcardCandidatesComputed is the pure output assembled by EvaluateWildcardCandidates.
type WildcardCandidatesComputed struct {
	Suggestions    []WildcardCandidateSuggestion
	Counts         WildcardCandidateCounts
	Answers        map[string]int
	Domains        []WildcardCandidateDomain
	LegacyRun      bool
	RecordsMissing int
}

// normalizeOwnerName compares organisation names in lower case, without dots, commas or quotes,
// with single spaces.
func normalizeOwnerName(name string) string {
	var b strings.Builder
	b.Grow(len(name))
	for _, r := range strings.ToLower(name) {
		switch r {
		case '.', ',', '"', '\'', '`', '\u2018', '\u2019', '\u201c', '\u201d':
			continue
		default:
			b.WriteRune(r)
		}
	}
	return strings.Join(strings.Fields(b.String()), " ")
}

var legalSuffixWords = map[string]bool{
	"inc": true, "incorporated": true, "llc": true, "ltd": true, "limited": true,
	"corp": true, "corporation": true, "co": true, "company": true, "holdings": true,
	"holding": true, "group": true, "international": true, "intl": true, "global": true,
	"plc": true, "gmbh": true, "sa": true, "ag": true, "bv": true, "nv": true,
	"lp": true, "llp": true, "pty": true, "the": true, "of": true, "and": true,
	"services": true, "solutions": true, "technologies": true, "technology": true,
	"enterprises": true, "systems": true, "brands": true,
}

func significantOrgTokens(name string) []string {
	norm := normalizeOwnerName(name)
	var out []string
	var cur strings.Builder
	flush := func() {
		if cur.Len() == 0 {
			return
		}
		tok := cur.String()
		cur.Reset()
		if len(tok) >= 3 && !legalSuffixWords[tok] {
			out = append(out, tok)
		}
	}
	for _, r := range norm {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			cur.WriteRune(r)
		} else {
			flush()
		}
	}
	flush()
	return out
}

// commonNameWords start the names of thousands of unrelated companies, so one of them alone says nothing.
var commonNameWords = map[string]bool{
	"advanced": true, "american": true, "atlantic": true, "black": true, "canadian": true, "capital": true,
	"central": true, "cloud": true, "creative": true, "digital": true, "direct": true, "eastern": true,
	"energy": true, "european": true, "express": true, "first": true, "future": true, "general": true,
	"golden": true, "great": true, "green": true, "health": true, "media": true, "medical": true,
	"modern": true, "national": true, "northern": true, "online": true, "pacific": true, "power": true,
	"premier": true, "prime": true, "professional": true, "quality": true, "royal": true, "silver": true,
	"smart": true, "southern": true, "standard": true, "super": true, "total": true, "travel": true,
	"trust": true, "united": true, "universal": true, "western": true, "white": true, "world": true,
}

// isSimilarCompanyName reports whether org looks like a subsidiary or regional variant of companyName
// or of one of the known organisation names: it starts with that whole name, or with its first word
// when that word is a rare one.
func isSimilarCompanyName(org, companyName string, knownOriginals []string) bool {
	if org == "" || isHiddenOwner(org) {
		return false
	}
	tokens := significantOrgTokens(org)
	if len(tokens) == 0 {
		return false
	}
	startsLike := func(name string, shortest int) bool {
		want := significantOrgTokens(name)
		if len(want) == 0 {
			return false
		}
		if len(tokens) >= len(want) && slices.Equal(tokens[:len(want)], want) && len(strings.Join(want, "")) >= shortest {
			return true
		}
		return tokens[0] == want[0] && len(want[0]) >= 5 && !commonNameWords[want[0]]
	}
	if startsLike(companyName, 1) {
		return true
	}
	return slices.ContainsFunc(knownOriginals, func(name string) bool { return startsLike(name, 4) })
}

// bigProviderNameServerSuffixes lists shared registrar/DNS/website-builder name servers that
// thousands of unrelated companies share, so matching them never counts as an ownership hint.
var bigProviderNameServerSuffixes = []string{
	"domaincontrol.com",
	"registrar-servers.com",
	"namecheaphosting.com",
	"namecheap.com",
	"cloudflare.com",
	"wixdns.net",
	"wix.com",
	"squarespacedns.com",
	"squarespace.com",
	"shopify.com",
	"myshopify.com",
	"markmonitor.com",
	"googledomains.com",
	"dreamhost.com",
	"bluehost.com",
	"hostgator.com",
	"worldnic.com",
	"register.com",
	"ui-dns.com",
	"ui-dns.org",
	"ui-dns.de",
	"ui-dns.biz",
	"1and1.com",
	"digitalocean.com",
	"linode.com",
	"hover.com",
	"dnsowl.com",
	"porkbun.com",
	"wordpress.com",
	"siteground.net",
	"vercel-dns.com",
	"name.com",
	"hostinger.com",
	"dns-parking.com",
	"ovh.net",
	"gandi.net",
	"enom.com",
	"name-services.com",
	"cscdns.net",
	"cscdns.uk",
	"azure-dns.com",
	"azure-dns.net",
	"azure-dns.org",
	"azure-dns.info",
	"nsone.net",
	"dynect.net",
	"dnsmadeeasy.com",
	"ultradns.com",
	"ultradns.net",
	"ultradns.org",
	"ultradns.biz",
	"ultradns.info",
	"ultradns.co.uk",
}

func isBigProviderNS(ns string) bool {
	host := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(ns), "."))
	if host == "" {
		return true
	}
	return companyHasSuffix(host, bigProviderNameServerSuffixes)
}

// ownNameServers returns the name servers that can tell owners apart: not the ones of a big provider,
// and not the ones that a domain of somebody else uses too.
func ownNameServers(rec *InvestigateRecords, usedByOthers map[string]bool) []string {
	if rec == nil {
		return nil
	}
	var out []string
	for _, ns := range rec.NameServers {
		h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(ns), "."))
		if h != "" && !isBigProviderNS(h) && !usedByOthers[h] && !slices.Contains(out, h) {
			out = append(out, h)
		}
	}
	return out
}

// sameNameServerSet needs the whole smaller set to match. Amazon gives every domain four of about 2,000
// name servers, so two strangers in one long list often have a single one in common.
func sameNameServerSet(a, b []string) bool {
	if len(a) == 0 || len(b) == 0 {
		return false
	}
	shared := 0
	for _, h := range a {
		if slices.Contains(b, h) {
			shared++
		}
	}
	return shared == min(len(a), len(b)) && (shared >= 2 || len(a) == len(b))
}

// corporateRegistrarBrands sell to companies only, so a domain there belongs to some company. The same
// brand has another legal name per country.
var corporateRegistrarBrands = []string{
	"markmonitor", "csc corporate domains", "corporation service company", "com laude", "nom-iq",
	"safenames", "safebrands", "brandsight", "brandshelter", "nameshield", "lexsynergy", "ipmirror",
}

func corporateRegistrar(name string) string {
	norm := normalizeOwnerName(name)
	for _, brand := range corporateRegistrarBrands {
		if strings.Contains(norm, brand) {
			return brand
		}
	}
	return ""
}

func isSameRegistrar(a, b string) bool {
	if na := normalizeOwnerName(a); na != "" && na == normalizeOwnerName(b) {
		return true
	}
	brand := corporateRegistrar(a)
	return brand != "" && brand == corporateRegistrar(b)
}

// certificateProofYears is how long a certificate proves who has a domain today. Certificates run out
// after about a year, and a sold domain keeps its registration date.
const certificateProofYears = 3

func isRecentCertificate(last string, nowYear int) bool {
	return nowYear <= 0 || last >= fmt.Sprintf("%04d", nowYear-certificateProofYears)
}

var interestingSubdomainWords = map[string]bool{
	"dev": true, "qa": true, "test": true, "tst": true, "stage": true, "staging": true,
	"stg": true, "uat": true, "preprod": true, "beta": true, "sandbox": true, "demo": true,
	"int": true, "internal": true, "vpn": true, "admin": true, "sso": true, "gw": true,
	"gateway": true,
}

// isInterestingSubdomain splits a subdomain prefix at dots, dashes, underscores and digits and
// checks whether any piece matches the test/admin/gateway word list.
func isInterestingSubdomain(prefix string) bool {
	var cur strings.Builder
	check := func() bool {
		if cur.Len() == 0 {
			return false
		}
		word := cur.String()
		cur.Reset()
		return interestingSubdomainWords[word]
	}
	for _, r := range strings.ToLower(prefix) {
		if r >= 'a' && r <= 'z' {
			cur.WriteRune(r)
		} else {
			if check() {
				return true
			}
		}
	}
	return check()
}

type ctlDomainStats struct {
	subdomains []string
	testSubs   []string
	totalNames int
}

// parseCTLSubdomainStats indexes the newline-separated hostnames stored in ctl_company_scans.result
// by registrable root domain.
func parseCTLSubdomainStats(rawResult string) map[string]*ctlDomainStats {
	stats := map[string]*ctlDomainStats{}
	seenFull := map[string]bool{}
	seenSub := map[string]map[string]bool{}

	for _, line := range strings.Split(rawResult, "\n") {
		h := strings.ToLower(strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(line), "*."), "."))
		if h == "" || strings.ContainsAny(h, " ,") {
			continue
		}
		root := companyRegistrableDomain(h)
		if root == "" {
			continue
		}
		st := stats[root]
		if st == nil {
			st = &ctlDomainStats{}
			stats[root] = st
			seenSub[root] = map[string]bool{}
		}
		if !seenFull[h] {
			seenFull[h] = true
			st.totalNames++
		}
		suffix := "." + root
		if strings.HasSuffix(h, suffix) {
			prefix := strings.TrimSuffix(h, suffix)
			if prefix != "" && !seenSub[root][prefix] {
				seenSub[root][prefix] = true
				st.subdomains = append(st.subdomains, prefix)
				if isInterestingSubdomain(prefix) {
					st.testSubs = append(st.testSubs, prefix)
				}
			}
		}
	}
	for _, st := range stats {
		slices.Sort(st.subdomains)
		slices.Sort(st.testSubs)
	}
	return stats
}

// ctlDomainSuggestions returns up to two root domains with the most names in the certificate
// search, used as the default suggestion before Investigate has run.
func ctlDomainSuggestions(rawResult string, rawCerts []byte) []WildcardCandidateSuggestion {
	stats := parseCTLSubdomainStats(rawResult)
	counts := map[string]int{}
	for root, st := range stats {
		n := len(st.subdomains)
		if n == 0 {
			n = st.totalNames
		}
		if n > 0 {
			counts[root] = n
		}
	}
	if len(counts) == 0 && len(rawCerts) > 0 {
		var certs map[string][]CTLCertificateSummary
		if json.Unmarshal(rawCerts, &certs) == nil {
			for root, list := range certs {
				total := 0
				for _, c := range list {
					total += c.Count
				}
				if total > 0 {
					counts[root] = total
				}
			}
		}
	}
	if len(counts) == 0 {
		return []WildcardCandidateSuggestion{}
	}
	list := make([]WildcardCandidateSuggestion, 0, len(counts))
	for root, n := range counts {
		list = append(list, WildcardCandidateSuggestion{Domain: root, Names: n})
	}
	sort.Slice(list, func(i, j int) bool {
		if list[i].Names != list[j].Names {
			return list[i].Names > list[j].Names
		}
		return list[i].Domain < list[j].Domain
	})
	if len(list) > 2 {
		list = list[:2]
	}
	return list
}

func sampleSubdomains(st *ctlDomainStats, limit int) []string {
	if st == nil || len(st.subdomains) == 0 || limit <= 0 {
		return []string{}
	}
	out := make([]string, 0, min(limit, len(st.subdomains)))
	seen := make(map[string]bool, limit)
	for _, s := range st.testSubs {
		if len(out) >= limit {
			break
		}
		seen[s] = true
		out = append(out, s)
	}
	for _, s := range st.subdomains {
		if len(out) >= limit {
			break
		}
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

func scoreNamesBelow(n int) int {
	if n <= 0 {
		return 0
	}
	pts := int(math.Round(12 * math.Log10(float64(n+1))))
	if pts > 30 {
		return 30
	}
	if pts < 0 {
		return 0
	}
	return pts
}

func scoreTestNames(t int) int {
	if t <= 0 {
		return 0
	}
	pts := int(math.Round(9 * math.Log10(float64(t+1))))
	if pts > 20 {
		return 20
	}
	if pts < 0 {
		return 0
	}
	return pts
}

func scoreForgotten(ssl *SSLInfo, visit *InvestigateVisit, nowYear int) int {
	best := 0
	if ssl != nil {
		if ssl.IsSelfSigned && 25 > best {
			best = 25
		}
		if ssl.IsExpired && 20 > best {
			best = 20
		}
		if ssl.IsMismatched && 15 > best {
			best = 15
		}
	}
	if visit != nil && visit.CopyrightYear > 0 && nowYear > 0 && nowYear-visit.CopyrightYear >= 3 && 10 > best {
		best = 10
	}
	return best
}

func domainStemToken(domain string) string {
	d := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(domain), "."))
	if d == "" {
		return ""
	}
	labels := strings.Split(d, ".")
	if len(labels) < 2 {
		return companyMatchToken(d)
	}
	// Strip known multi-label public suffix if present, else strip the single TLD.
	for take := len(labels) - 1; take >= 2; take-- {
		suffix := strings.Join(labels[len(labels)-take:], ".")
		if companyKnownMultiLabelSuffixes[suffix] || companyPlatformSuffixes[suffix] {
			return companyMatchToken(strings.Join(labels[:len(labels)-take], "."))
		}
	}
	return companyMatchToken(strings.Join(labels[:len(labels)-1], "."))
}

func companyBaseToken(companyName string) string {
	toks := significantOrgTokens(companyName)
	if len(toks) > 0 {
		return strings.Join(toks, "")
	}
	return companyMatchToken(companyName)
}

func scoreEasyToMiss(domain, companyName, confirmedDomain string) int {
	stem := domainStemToken(domain)
	if stem == "" {
		return 0
	}
	compTok := companyBaseToken(companyName)
	if len(compTok) >= 3 && strings.Contains(stem, compTok) {
		return 0
	}
	fullCompTok := companyMatchToken(companyName)
	if len(fullCompTok) >= 3 && strings.Contains(stem, fullCompTok) {
		return 0
	}
	if confirmedDomain != "" {
		confStem := domainStemToken(confirmedDomain)
		if len(confStem) >= 3 && strings.Contains(stem, confStem) {
			return 0
		}
	}
	return 15
}

func scoreTryNow(httpInfo *HTTPInfo, visit *InvestigateVisit) int {
	if visit != nil && visit.SignIn {
		return 10
	}
	if httpInfo != nil && httpInfo.StatusCode == 200 && strings.TrimSpace(httpInfo.Title) != "" {
		return 5
	}
	return 0
}

type parsedNetRange struct {
	prefix       netip.Prefix
	cidr         string
	organization string
	normOrg      string
}

func parseNetworkRangesForOwnership(ranges []WildcardCandidateNetworkRange) []parsedNetRange {
	out := make([]parsedNetRange, 0, len(ranges))
	for _, r := range ranges {
		p, err := netip.ParsePrefix(strings.TrimSpace(r.CIDR))
		if err != nil {
			continue
		}
		norm := normalizeOwnerName(r.Organization)
		if norm == "" {
			continue
		}
		out = append(out, parsedNetRange{
			prefix:       p.Masked(),
			cidr:         p.Masked().String(),
			organization: strings.TrimSpace(r.Organization),
			normOrg:      norm,
		})
	}
	return out
}

func matchKnownNetworkRange(ipStr string, ranges []parsedNetRange, knownNames map[string]string) *parsedNetRange {
	addr, err := netip.ParseAddr(strings.TrimSpace(ipStr))
	if err != nil {
		return nil
	}
	addr = addr.Unmap()
	for i := range ranges {
		if ranges[i].prefix.Contains(addr) && knownNames[ranges[i].normOrg] != "" {
			return &ranges[i]
		}
	}
	return nil
}

// newestKnownCTLCert returns the newest CTL certificate entry for domain whose organisation is in
// knownNames, or nil if none matches.
func newestKnownCTLCert(certs []CTLCertificateSummary, knownNames map[string]string) *CTLCertificateSummary {
	var best *CTLCertificateSummary
	for i := range certs {
		c := &certs[i]
		if knownNames[normalizeOwnerName(c.Org)] == "" {
			continue
		}
		if best == nil || c.Last > best.Last || (c.Last == best.Last && c.Count > best.Count) {
			best = c
		}
	}
	return best
}

// buildKnownCompanyNames collects the names the company registers domains and certificates under. The live
// certificate of a site can name its CDN, so it only teaches a name on the confirmed domain, and only
// one that looks like the company's.
func buildKnownCompanyNames(
	companyName string,
	confirmed *InvestigateConfirmed,
	byDomain map[string]*InvestigateResult,
	ctlCerts map[string][]CTLCertificateSummary,
	nowYear int,
) (map[string]string, []string) {
	known := map[string]string{}
	add := func(raw string) {
		raw = strings.TrimSpace(raw)
		if raw == "" || isHiddenOwner(raw) {
			return
		}
		norm := normalizeOwnerName(raw)
		if norm != "" && known[norm] == "" {
			known[norm] = raw
		}
	}

	if confirmed == nil || strings.TrimSpace(confirmed.Domain) == "" {
		return known, nil
	}
	confDomain := strings.ToLower(strings.TrimSpace(confirmed.Domain))
	var confRec *InvestigateRecords
	if res := byDomain[confDomain]; res != nil {
		confRec = res.Records
	}

	// Step 1: registered owner of the confirmed domain, unless hidden.
	if confirmed.Owner != "" {
		add(confirmed.Owner)
	} else if confRec != nil && !confRec.OwnerHidden && confRec.Owner != "" {
		add(confRec.Owner)
	}

	confSince := strings.TrimSpace(confirmed.Since)
	if confSince == "" && confRec != nil {
		confSince = strings.TrimSpace(confRec.Since)
	}
	confRegistrar := strings.TrimSpace(confirmed.Registrar)
	if confRegistrar == "" && confRec != nil {
		confRegistrar = strings.TrimSpace(confRec.Registrar)
	}

	if res := byDomain[confDomain]; res != nil && res.Visit != nil && res.Visit.Certificate != nil {
		if cert := res.Visit.Certificate; certificateCovers(cert.Names, confDomain) && isSimilarCompanyName(cert.Org, companyName, nil) {
			add(cert.Org)
		}
	}

	// Step 2: organisations on certificates for the confirmed domain, from the certificate search,
	// if issued after its registration. Some endings have no public registry (.io, .de), so without a
	// date only the newest certificate counts: the domain is the company's today.
	if confSince != "" {
		for _, c := range ctlCerts[confDomain] {
			if c.Last != "" && c.Last >= confSince {
				add(c.Org)
			}
		}
	} else {
		newest := ""
		for _, c := range ctlCerts[confDomain] {
			newest = max(newest, c.Last)
		}
		for _, c := range ctlCerts[confDomain] {
			if c.Last != "" && c.Last == newest {
				add(c.Org)
			}
		}
	}

	// Step 3: one more round - the owner of another domain if that domain has a certificate of a
	// known name newer than its registration AND the same registrar as the confirmed domain. The
	// certificate has to be recent, or a sold domain would teach the name of its buyer.
	if confRegistrar != "" && len(known) > 0 {
		var round2 []string
		for domain, res := range byDomain {
			if domain == confDomain || res == nil || res.Records == nil {
				continue
			}
			rec := res.Records
			if rec.State != "registered" || rec.OwnerHidden || rec.Owner == "" || isHiddenOwner(rec.Owner) || rec.Since == "" {
				continue
			}
			if !isSameRegistrar(rec.Registrar, confRegistrar) {
				continue
			}
			bestCert := newestKnownCTLCert(ctlCerts[domain], known)
			if bestCert != nil && bestCert.Last != "" && bestCert.Last >= rec.Since && isRecentCertificate(bestCert.Last, nowYear) {
				round2 = append(round2, rec.Owner)
			}
		}
		slices.Sort(round2)
		for _, owner := range round2 {
			add(owner)
		}
	}

	originals := make([]string, 0, len(known))
	for _, orig := range known {
		originals = append(originals, orig)
	}
	slices.Sort(originals)
	return known, originals
}

// EvaluateWildcardCandidates computes ownership, evidence signs, priority points, tab counts,
// visit answer counts, and suggestions purely from stored facts.
func EvaluateWildcardCandidates(in WildcardCandidatesInput) WildcardCandidatesComputed {
	out := WildcardCandidatesComputed{
		Suggestions: ctlDomainSuggestions(in.CTLRawResult, nil),
		Answers:     map[string]int{},
		Domains:     make([]WildcardCandidateDomain, 0, len(in.Consolidated)),
	}
	if len(out.Suggestions) == 0 && len(in.CTLCertificates) > 0 {
		if raw, err := json.Marshal(in.CTLCertificates); err == nil {
			out.Suggestions = ctlDomainSuggestions("", raw)
		}
	}

	ctlStats := parseCTLSubdomainStats(in.CTLRawResult)
	netRanges := parseNetworkRangesForOwnership(in.NetworkRanges)

	byDomain := make(map[string]*InvestigateResult, len(in.InvestigateResults))
	hasNewFacts := false
	for i := range in.InvestigateResults {
		res := &in.InvestigateResults[i]
		key := strings.ToLower(strings.TrimSpace(res.Domain))
		if key == "" {
			continue
		}
		byDomain[key] = res
		if res.Records != nil || res.Visit != nil {
			hasNewFacts = true
		}
	}
	if len(in.InvestigateResults) > 0 && !hasNewFacts {
		out.LegacyRun = true
	}

	knownNames, knownOriginals := buildKnownCompanyNames(in.CompanyName, in.Confirmed, byDomain, in.CTLCertificates, in.NowYear)
	confirmedDomain := ""
	confirmedRegistrar := ""
	confirmedByUser := false
	if in.Confirmed != nil {
		confirmedDomain = strings.ToLower(strings.TrimSpace(in.Confirmed.Domain))
		confirmedByUser = in.Confirmed.ByUser
		confirmedRegistrar = in.Confirmed.Registrar
		if res := byDomain[confirmedDomain]; confirmedRegistrar == "" && res != nil && res.Records != nil {
			confirmedRegistrar = res.Records.Registrar
		}
	}

	// Count shared page hashes across the consolidated list.
	pageCounts := map[string]int{}
	for _, rawDomain := range in.Consolidated {
		d := strings.ToLower(strings.TrimSpace(rawDomain))
		if res := byDomain[d]; res != nil && res.Visit != nil && res.Visit.Page != "" {
			pageCounts[res.Visit.Page]++
		}
	}

	// Pass 1: evaluate definitive rules 1 through 7 so we know all proven and other domains before
	// evaluating hints (rule 8) and excluding signs shared with other domains.
	type evalState struct {
		domain        string
		res           *InvestigateResult
		whose         string
		signs         []WildcardCandidateSign
		bestKnownCert *CTLCertificateSummary
		matchedNet    *parsedNetRange
	}
	states := make([]*evalState, 0, len(in.Consolidated))
	seenConsolidated := make(map[string]bool, len(in.Consolidated))

	for _, rawDomain := range in.Consolidated {
		d := strings.ToLower(strings.TrimSpace(rawDomain))
		if d == "" || seenConsolidated[d] {
			continue
		}
		seenConsolidated[d] = true

		st := &evalState{domain: d, res: byDomain[d]}
		states = append(states, st)

		if st.res == nil || (st.res.Records == nil && st.res.Visit == nil) {
			st.whose = "unchecked"
			continue
		}

		rec := st.res.Records
		visit := st.res.Visit
		if rec == nil || rec.State == "unknown" || rec.OwnerUnread {
			out.RecordsMissing++
		}
		if visit != nil && visit.Answer != "" {
			out.Answers[visit.Answer]++
		}

		st.bestKnownCert = newestKnownCTLCert(in.CTLCertificates[d], knownNames)
		st.matchedNet = matchKnownNetworkRange(st.res.IPAddress, netRanges, knownNames)

		// The user said that this one is theirs, so a hidden owner does not take it out of the list.
		if confirmedByUser && d == confirmedDomain {
			st.whose = "proven"
			if rec != nil && rec.Owner != "" && !rec.OwnerHidden {
				st.signs = append(st.signs, WildcardCandidateSign{Says: "yes", Code: "registered", Value: rec.Owner})
			}
			st.signs = append(st.signs, WildcardCandidateSign{Says: "yes", Code: "confirmed", Value: d})
			continue
		}

		// Rule 1: Registered to a known name -> proven.
		if rec != nil && rec.Owner != "" && !rec.OwnerHidden && knownNames[normalizeOwnerName(rec.Owner)] != "" {
			st.whose = "proven"
			st.signs = append(st.signs, WildcardCandidateSign{Says: "yes", Code: "registered", Value: rec.Owner})
			continue
		}

		// Rule 2: Address in a consolidated network range whose org is a known name -> proven.
		if st.matchedNet != nil {
			st.whose = "proven"
			st.signs = append(st.signs, WildcardCandidateSign{
				Says:  "yes",
				Code:  "own_network",
				Value: st.matchedNet.cidr + ", " + st.matchedNet.organization,
			})
			continue
		}

		otherOwner := rec != nil && rec.Owner != "" && !rec.OwnerHidden && !isHiddenOwner(rec.Owner)

		// Rule 3: Site's own certificate covers this domain and names a known org -> proven, or likely when
		// the record names an owner that is not known.
		if visit != nil && visit.Certificate != nil && visit.Certificate.Org != "" &&
			knownNames[normalizeOwnerName(visit.Certificate.Org)] != "" &&
			certificateCovers(visit.Certificate.Names, d) {
			st.whose = "proven"
			st.signs = append(st.signs, WildcardCandidateSign{Says: "yes", Code: "site_certificate", Value: visit.Certificate.Org})
			if otherOwner {
				st.whose = "likely"
				st.signs = append(st.signs, WildcardCandidateSign{Says: "no", Code: "registered_other", Value: rec.Owner})
			}
			continue
		}

		// Rule 4: Registered to a readable, different owner -> other. Subsidiaries are learned from the
		// certificate search, so without one an owner with a similar name stays open.
		if otherOwner {
			if in.CTLCertificates == nil && isSimilarCompanyName(rec.Owner, in.CompanyName, knownOriginals) {
				st.whose = "maybe"
				st.signs = append(st.signs, WildcardCandidateSign{Says: "yes", Code: "similar_owner", Value: rec.Owner})
			} else {
				st.whose = "other"
				st.signs = append(st.signs, WildcardCandidateSign{Says: "no", Code: "registered_other", Value: rec.Owner})
			}
			continue
		}

		// Rule 5: Newest CTL certificate of a known name is newer than registration -> proven if it is recent.
		// An old one is a hint in pass 2.
		if st.bestKnownCert != nil && st.bestKnownCert.Last != "" &&
			rec != nil && rec.State != "not_registered" && rec.Since != "" &&
			st.bestKnownCert.Last >= rec.Since && isRecentCertificate(st.bestKnownCert.Last, in.NowYear) {
			st.whose = "proven"
			st.signs = append(st.signs, WildcardCandidateSign{Says: "yes", Code: "certificate", Value: st.bestKnownCert.Org})
			continue
		}

		// Rule 6: Not registered -> was_theirs if it once had a known-name cert, else none.
		if rec != nil && rec.State == "not_registered" {
			if st.bestKnownCert != nil {
				st.whose = "was_theirs"
				st.signs = append(st.signs,
					WildcardCandidateSign{Says: "yes", Code: "had_certificate", Value: st.bestKnownCert.Org},
					WildcardCandidateSign{Says: "no", Code: "not_registered", Value: ""},
				)
			} else {
				st.whose = "none"
				st.signs = append(st.signs, WildcardCandidateSign{Says: "no", Code: "not_registered", Value: ""})
			}
			continue
		}

		// Rule 7: Newest CTL certificate of a known name is older than registration -> other.
		if st.bestKnownCert != nil && st.bestKnownCert.Last != "" &&
			rec != nil && rec.Since != "" && st.bestKnownCert.Last < rec.Since {
			year := rec.Since
			if len(year) >= 4 {
				year = year[:4]
			}
			st.whose = "other"
			st.signs = append(st.signs, WildcardCandidateSign{Says: "no", Code: "registered_again", Value: year})
			continue
		}
	}

	// Collect shared signs from all "other" domains so they never count as hints.
	otherNS := map[string]bool{}
	otherIPs := map[string]bool{}
	otherTracking := map[string]bool{}
	otherIcons := map[string]bool{}
	for _, st := range states {
		if st.whose != "other" || st.res == nil {
			continue
		}
		if st.res.Records != nil {
			for _, ns := range st.res.Records.NameServers {
				h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(ns), "."))
				if h != "" {
					otherNS[h] = true
				}
			}
		}
		if ip := strings.TrimSpace(st.res.IPAddress); ip != "" && ip != "N/A" {
			otherIPs[ip] = true
		}
		if st.res.Visit != nil {
			for _, tid := range st.res.Visit.Tracking {
				if tid != "" {
					otherTracking[tid] = true
				}
			}
			if st.res.Visit.Icon != "" {
				otherIcons[st.res.Visit.Icon] = true
			}
		}
	}

	// Collect proven signs (deterministic domain order for stable example names).
	provenDomains := map[string]bool{}
	if confirmedByUser {
		provenDomains[confirmedDomain] = true
	}
	type nameServerSet struct {
		domain string
		hosts  []string
	}
	var provenNS []nameServerSet
	provenIPs := map[string]string{}
	provenTracking := map[string]string{}
	provenIcons := map[string]string{}
	for _, st := range states {
		if st.whose != "proven" || st.res == nil {
			continue
		}
		provenDomains[st.domain] = true
		if hosts := ownNameServers(st.res.Records, otherNS); len(hosts) > 0 {
			provenNS = append(provenNS, nameServerSet{st.domain, hosts})
		}
		if ip := strings.TrimSpace(st.res.IPAddress); ip != "" && ip != "N/A" && !otherIPs[ip] && provenIPs[ip] == "" {
			provenIPs[ip] = st.domain
		}
		if st.res.Visit != nil {
			for _, tid := range st.res.Visit.Tracking {
				if tid != "" && !otherTracking[tid] && provenTracking[tid] == "" {
					provenTracking[tid] = st.domain
				}
			}
			if st.res.Visit.Icon != "" && !otherIcons[st.res.Visit.Icon] && provenIcons[st.res.Visit.Icon] == "" {
				provenIcons[st.res.Visit.Icon] = st.domain
			}
		}
	}

	// Pass 2: evaluate Rules 8, 9, and 10 for undecided domains, and attach supporting evidence.
	for _, st := range states {
		if st.whose == "" {
			rec := st.res.Records
			visit := st.res.Visit
			hints := 0
			var hintSigns []WildcardCandidateSign
			// Supporting signs count only next to a hint: strangers share a host's address and a registrar.
			var supportSigns []WildcardCandidateSign
			goesElsewhere := ""

			// Hint 1: Certificate of a known name when the registration date is unknown.
			if st.bestKnownCert != nil && (rec == nil || rec.Since == "") {
				hints++
				hintSigns = append(hintSigns, WildcardCandidateSign{
					Says:  "yes",
					Code:  "certificate_no_date",
					Value: st.bestKnownCert.Org,
				})
			}
			if st.bestKnownCert != nil && rec != nil && rec.Since != "" && st.bestKnownCert.Last >= rec.Since {
				hints++
				hintSigns = append(hintSigns, WildcardCandidateSign{
					Says:  "yes",
					Code:  "old_certificate",
					Value: st.bestKnownCert.Org + ", last in " + st.bestKnownCert.Last[:min(4, len(st.bestKnownCert.Last))],
				})
			}

			// Hint 2: Redirect to a proven domain.
			if visit != nil && visit.GoesTo != "" {
				targetRoot := companyRegistrableDomain(visit.GoesTo)
				if targetRoot == "" {
					targetRoot = strings.ToLower(visit.GoesTo)
				}
				if targetRoot != st.domain && provenDomains[targetRoot] {
					hints++
					hintSigns = append(hintSigns, WildcardCandidateSign{
						Says:  "yes",
						Code:  "redirects_to",
						Value: visit.GoesTo,
					})
				} else if targetRoot != st.domain {
					goesElsewhere = visit.GoesTo
				}
			}

			// Hint 3: Name servers of a proven domain. Its address only supports.
			var matchedNSRef, matchedIPRef string
			hosts := ownNameServers(rec, otherNS)
			for _, set := range provenNS {
				if sameNameServerSet(hosts, set.hosts) {
					matchedNSRef = set.domain
					break
				}
			}
			if ip := strings.TrimSpace(st.res.IPAddress); ip != "" && ip != "N/A" {
				if ref := provenIPs[ip]; ref != "" && ref != st.domain {
					matchedIPRef = ref
				}
			}
			if matchedNSRef != "" {
				hints++
				hintSigns = append(hintSigns, WildcardCandidateSign{Says: "yes", Code: "same_ns", Value: matchedNSRef})
			} else if matchedIPRef != "" {
				supportSigns = append(supportSigns, WildcardCandidateSign{Says: "yes", Code: "same_ip", Value: matchedIPRef})
			}
			if rec != nil && corporateRegistrar(rec.Registrar) != "" && isSameRegistrar(rec.Registrar, confirmedRegistrar) {
				supportSigns = append(supportSigns, WildcardCandidateSign{Says: "yes", Code: "same_registrar", Value: confirmedDomain})
			}

			// Hint 4: Tracking ID of a proven domain.
			if visit != nil {
				for _, tid := range visit.Tracking {
					if ref := provenTracking[tid]; ref != "" && ref != st.domain {
						hints++
						hintSigns = append(hintSigns, WildcardCandidateSign{
							Says:  "yes",
							Code:  "same_tracking",
							Value: ref,
						})
						break
					}
				}
			}

			// Hint 5: Site icon of a proven domain.
			if visit != nil && visit.Icon != "" {
				if ref := provenIcons[visit.Icon]; ref != "" && ref != st.domain {
					hints++
					hintSigns = append(hintSigns, WildcardCandidateSign{
						Says:  "yes",
						Code:  "same_icon",
						Value: ref,
					})
				}
			}

			// Rule 8: Two hints, or one with support -> likely. One hint, or a site that sends its visitors to
			// a domain that is not theirs -> maybe.
			if hints >= 1 {
				st.whose = "maybe"
				st.signs = append(append(st.signs, hintSigns...), supportSigns...)
				if goesElsewhere != "" {
					st.signs = append(st.signs, WildcardCandidateSign{Says: "no", Code: "goes_elsewhere", Value: goesElsewhere})
				} else if hints >= 2 || len(supportSigns) > 0 {
					st.whose = "likely"
				}
			} else {
				// Rule 9: Certificate issued to a similar company name -> maybe, unless the domain was
				// registered again after it.
				var similarOrg string
				for _, c := range in.CTLCertificates[st.domain] {
					if rec != nil && rec.Since != "" && c.Last != "" && c.Last < rec.Since {
						continue
					}
					if isSimilarCompanyName(c.Org, in.CompanyName, knownOriginals) {
						similarOrg = c.Org
						break
					}
				}
				if similarOrg == "" && visit != nil && visit.Certificate != nil &&
					certificateCovers(visit.Certificate.Names, st.domain) &&
					isSimilarCompanyName(visit.Certificate.Org, in.CompanyName, knownOriginals) {
					similarOrg = visit.Certificate.Org
				}
				if similarOrg != "" {
					st.whose = "maybe"
					st.signs = append(st.signs, WildcardCandidateSign{
						Says:  "yes",
						Code:  "similar_certificate",
						Value: similarOrg,
					})
				} else {
					// Rule 10: Otherwise -> none. Company name on the page never counts.
					st.whose = "none"
					if st.res.CompanyMatch {
						st.signs = append(st.signs, WildcardCandidateSign{
							Says:  "no",
							Code:  "only_page_words",
							Value: in.CompanyName,
						})
					}
				}
			}
		}

		// Append supporting details without changing the primary deciding sign at signs[0].
		if st.res != nil && st.whose != "unchecked" {
			hasCode := func(code string) bool {
				for _, s := range st.signs {
					if s.Code == code {
						return true
					}
				}
				return false
			}
			if st.domain == confirmedDomain && confirmedByUser && !hasCode("confirmed") {
				st.signs = append(st.signs, WildcardCandidateSign{Says: "yes", Code: "confirmed", Value: st.domain})
			}
			if st.whose == "proven" {
				if st.matchedNet != nil && !hasCode("own_network") {
					st.signs = append(st.signs, WildcardCandidateSign{
						Says:  "yes",
						Code:  "own_network",
						Value: st.matchedNet.cidr + ", " + st.matchedNet.organization,
					})
				}
				if st.bestKnownCert != nil && st.res.Records != nil && st.res.Records.Since != "" &&
					st.bestKnownCert.Last >= st.res.Records.Since && !hasCode("certificate") {
					st.signs = append(st.signs, WildcardCandidateSign{
						Says:  "yes",
						Code:  "certificate",
						Value: st.bestKnownCert.Org,
					})
				}
				if st.res.Visit != nil && st.res.Visit.GoesTo != "" && !hasCode("redirects_to") {
					targetRoot := companyRegistrableDomain(st.res.Visit.GoesTo)
					if targetRoot == "" {
						targetRoot = strings.ToLower(st.res.Visit.GoesTo)
					}
					if targetRoot != st.domain && provenDomains[targetRoot] {
						st.signs = append(st.signs, WildcardCandidateSign{
							Says:  "yes",
							Code:  "redirects_to",
							Value: st.res.Visit.GoesTo,
						})
					}
				}
			}
			if st.res.Records != nil && st.res.Records.OwnerHidden && !hasCode("owner_hidden") {
				st.signs = append(st.signs, WildcardCandidateSign{Says: "neutral", Code: "owner_hidden", Value: ""})
			} else if st.whose == "none" && !hasCode("not_registered") && !hasCode("owner_hidden") {
				if st.res.Records == nil || st.res.Records.State == "unknown" {
					st.signs = append(st.signs, WildcardCandidateSign{Says: "neutral", Code: "no_record", Value: ""})
				} else if st.res.Records.OwnerUnread {
					st.signs = append(st.signs, WildcardCandidateSign{Says: "neutral", Code: "owner_unread", Value: ""})
				} else if st.res.Records.Owner == "" {
					st.signs = append(st.signs, WildcardCandidateSign{Says: "neutral", Code: "no_owner_in_record", Value: ""})
				}
			}
		}

		// Score points (Section 5).
		var namesBelow, testNames int
		var sample []string
		if cst := ctlStats[st.domain]; cst != nil {
			namesBelow = len(cst.subdomains)
			testNames = len(cst.testSubs)
			sample = sampleSubdomains(cst, 5)
		} else {
			sample = []string{}
		}

		var sslInfo *SSLInfo
		var httpInfo *HTTPInfo
		var visit *InvestigateVisit
		if st.res != nil {
			sslInfo = st.res.SSL
			httpInfo = st.res.HTTP
			visit = st.res.Visit
		}

		parts := WildcardCandidateParts{
			Names:      scoreNamesBelow(namesBelow),
			TestNames:  scoreTestNames(testNames),
			Forgotten:  scoreForgotten(sslInfo, visit, in.NowYear),
			EasyToMiss: scoreEasyToMiss(st.domain, in.CompanyName, confirmedDomain),
			TryNow:     scoreTryNow(httpInfo, visit),
		}
		totalPoints := parts.Names + parts.TestNames + parts.Forgotten + parts.EasyToMiss + parts.TryNow

		front := WildcardCandidateFront{}
		samePageAs := 0
		if visit != nil {
			front.Answer = visit.Answer
			front.GoesTo = visit.GoesTo
			front.Empty = visit.Empty
			front.SignIn = visit.SignIn
			front.CopyrightYear = visit.CopyrightYear
			if visit.Page != "" && pageCounts[visit.Page] > 1 {
				samePageAs = pageCounts[visit.Page] - 1
			}
		}
		if httpInfo != nil {
			front.Status = httpInfo.StatusCode
			front.Title = httpInfo.Title
		}

		foundBy := in.FoundBy[st.domain]
		if foundBy == nil {
			foundBy = []string{}
		}
		shodan := in.ShodanFound[st.domain]
		if shodan == nil {
			shodan = []ShodanFoundReason{}
		}
		var targetID *string
		if tid, ok := in.ExistingTargets[st.domain]; ok && tid != "" {
			v := tid
			targetID = &v
		}
		signs := st.signs
		if signs == nil {
			signs = []WildcardCandidateSign{}
		}

		out.Domains = append(out.Domains, WildcardCandidateDomain{
			Domain:     st.domain,
			Whose:      st.whose,
			Signs:      signs,
			Points:     totalPoints,
			Parts:      parts,
			NamesBelow: namesBelow,
			TestNames:  testNames,
			Sample:     sample,
			Front:      front,
			SamePageAs: samePageAs,
			FoundBy:    foundBy,
			Shodan:     shodan,
			TargetID:   targetID,
		})

		switch st.whose {
		case "proven", "likely":
			out.Counts.Theirs++
		case "maybe", "was_theirs":
			out.Counts.Maybe++
		case "none":
			out.Counts.None++
		case "other":
			out.Counts.Other++
		default:
			out.Counts.Unchecked++
		}
		out.Counts.All++
	}

	sort.Slice(out.Domains, func(i, j int) bool {
		if out.Domains[i].Points != out.Domains[j].Points {
			return out.Domains[i].Points > out.Domains[j].Points
		}
		if out.Domains[i].NamesBelow != out.Domains[j].NamesBelow {
			return out.Domains[i].NamesBelow > out.Domains[j].NamesBelow
		}
		return out.Domains[i].Domain < out.Domains[j].Domain
	})

	return out
}
