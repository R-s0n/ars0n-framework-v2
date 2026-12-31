package utils

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// InvestigateRecords holds the public registration and DNS facts collected in phase 1 of
// Investigate. Nothing in this file sends requests to the target's own websites.
type InvestigateRecords struct {
	State       string   `json:"state"` // registered, not_registered or unknown
	Owner       string   `json:"owner"`
	OwnerHidden bool     `json:"owner_hidden"`
	Registrar   string   `json:"registrar"`
	Since       string   `json:"since"` // YYYY-MM-DD
	NameServers []string `json:"name_servers"`
	// OwnerUnread is set when the registrar that knows the owner did not answer.
	OwnerUnread bool `json:"owner_unread,omitempty"`
}

const (
	rdapDomainsAtOnce     = 24
	rdapPerRegistryAtOnce = 4
	rdapRequestTimeout    = 12 * time.Second
	rdapAttempts          = 3
	rdapMaxBodyBytes      = 1 << 20 // 1 MB
	rdapBootstrapTTL      = 24 * time.Hour
	rdapUserAgent         = "Ars0nFramework-RDAP/1.0"
)

var (
	ianaRDAPBootstrapURL = "https://data.iana.org/rdap/dns.json"
	rdapRetryWait        = 2 * time.Second
	// Measured: GoDaddy answers 6 lookups a minute and Tucows 1, both with "Retry-After: 60" or less.
	rdapCooldownDefault  = 30 * time.Second
	rdapCooldownMax      = 75 * time.Second
	rdapWaitAtMost       = 6 * time.Minute
	rdapTestAllowedHosts map[string]bool
	rdapTestTransport    http.RoundTripper

	lookupDomainIPs = func(ctx context.Context, domain string) ([]net.IPAddr, error) {
		tctx, cancel := context.WithTimeout(ctx, 6*time.Second)
		defer cancel()
		return net.DefaultResolver.LookupIPAddr(tctx, domain)
	}
	lookupDomainNS = func(ctx context.Context, domain string) ([]*net.NS, error) {
		tctx, cancel := context.WithTimeout(ctx, 6*time.Second)
		defer cancel()
		return net.DefaultResolver.LookupNS(tctx, domain)
	}
)

var (
	rdapBootstrapMu      sync.Mutex
	rdapBootstrapCache   map[string]string
	rdapBootstrapFetched time.Time
)

func resetRDAPBootstrapCache() {
	rdapBootstrapMu.Lock()
	rdapBootstrapCache = nil
	rdapBootstrapFetched = time.Time{}
	rdapBootstrapMu.Unlock()
}

// getRDAPBootstrap returns the TLD -> HTTPS RDAP base URL map from IANA, cached in memory for 24h.
func getRDAPBootstrap(ctx context.Context) (map[string]string, error) {
	rdapBootstrapMu.Lock()
	if rdapBootstrapCache != nil && time.Since(rdapBootstrapFetched) < rdapBootstrapTTL {
		cached := rdapBootstrapCache
		rdapBootstrapMu.Unlock()
		return cached, nil
	}
	rdapBootstrapMu.Unlock()

	services, err := fetchIANARDAPBootstrap(ctx)
	if err != nil {
		return nil, err
	}
	rdapBootstrapMu.Lock()
	rdapBootstrapCache = services
	rdapBootstrapFetched = time.Now()
	rdapBootstrapMu.Unlock()
	return services, nil
}

// fetchIANARDAPBootstrap downloads IANA's DNS RDAP registry list without target headers or cookies.
func fetchIANARDAPBootstrap(ctx context.Context) (map[string]string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, ianaRDAPBootstrapURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", rdapUserAgent)

	client := &http.Client{Timeout: rdapRequestTimeout}
	if rdapTestTransport != nil {
		client.Transport = rdapTestTransport
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("IANA RDAP list returned status %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, rdapMaxBodyBytes+1))
	if err != nil {
		return nil, err
	}
	if len(body) > rdapMaxBodyBytes {
		return nil, fmt.Errorf("IANA RDAP list exceeds %d bytes", rdapMaxBodyBytes)
	}
	var payload struct {
		Services [][][]string `json:"services"`
	}
	if err := json.Unmarshal(body, &payload); err != nil {
		return nil, fmt.Errorf("decode IANA RDAP list: %w", err)
	}
	services := make(map[string]string)
	for _, entry := range payload.Services {
		if len(entry) < 2 {
			continue
		}
		var baseURL string
		for _, candidate := range entry[1] {
			trimmed := strings.TrimRight(strings.TrimSpace(candidate), "/")
			if strings.HasPrefix(strings.ToLower(trimmed), "https://") {
				baseURL = trimmed
				break
			}
		}
		if baseURL == "" {
			continue
		}
		for _, tld := range entry[0] {
			clean := strings.ToLower(strings.Trim(strings.TrimSpace(tld), "."))
			if clean != "" {
				services[clean] = baseURL
			}
		}
	}
	return services, nil
}

// rdapServiceURLForDomain picks the registry URL for the longest matching ending of domain.
func rdapServiceURLForDomain(services map[string]string, domain string) string {
	clean := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(domain), "."))
	labels := strings.Split(clean, ".")
	if len(labels) < 2 {
		return ""
	}
	for i := 1; i < len(labels); i++ {
		ending := strings.Join(labels[i:], ".")
		if base, ok := services[ending]; ok && base != "" {
			return base
		}
	}
	return ""
}

// validateRDAPURL enforces HTTPS-only and blocks local/private/internal/own-service addresses
// before an RDAP registry or registrar request (or redirect) is sent.
func validateRDAPURL(ctx context.Context, rawURL string) error {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return fmt.Errorf("invalid RDAP URL: %w", err)
	}
	if !strings.EqualFold(u.Scheme, "https") {
		return fmt.Errorf("%w: RDAP URL must use HTTPS", ErrBlockedDestination)
	}
	if u.User != nil {
		return fmt.Errorf("%w: RDAP URL must not contain credentials", ErrBlockedDestination)
	}
	host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	if host == "" {
		return fmt.Errorf("%w: RDAP URL host is empty", ErrBlockedDestination)
	}
	if rdapTestAllowedHosts[u.Host] {
		return nil
	}
	if _, err := ValidateExternalURL(rawURL); err != nil {
		return err
	}
	if isOwnServiceName(host) {
		return fmt.Errorf("%w: %q is a service of the framework itself", ErrBlockedDestination, host)
	}
	if ip := net.ParseIP(host); ip != nil {
		if IsBlockedIP(ip) {
			return fmt.Errorf("%w: RDAP IP %s is blocked", ErrBlockedDestination, ip)
		}
		return nil
	}
	ips, err := lookupDomainIPs(ctx, host)
	if err != nil {
		return err
	}
	for _, ipAddr := range ips {
		if IsBlockedIP(ipAddr.IP) {
			return fmt.Errorf("%w: RDAP host %q resolved to blocked IP %s", ErrBlockedDestination, host, ipAddr.IP)
		}
	}
	return nil
}

// rdapHTTPClient returns a guarded HTTPS-only client with no target headers or cookies.
func rdapHTTPClient() *http.Client {
	var transport http.RoundTripper
	if rdapTestTransport != nil {
		transport = rdapTestTransport
	} else {
		transport = &http.Transport{
			DialContext:         TargetEgressDialContext(&net.Dialer{Timeout: 10 * time.Second}),
			TLSHandshakeTimeout: 10 * time.Second,
			DisableKeepAlives:   true,
		}
	}
	return &http.Client{
		Timeout:   rdapRequestTimeout,
		Transport: transport,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 3 {
				return errors.New("too many RDAP redirects")
			}
			return validateRDAPURL(req.Context(), req.URL.String())
		},
	}
}

var errRDAPRateLimited = errors.New("RDAP rate limited (429)")

type rdapHostLimiter struct {
	mu    sync.Mutex
	hosts map[string]chan struct{}
	until map[string]time.Time // when a service that refused us may be asked again
}

// rdapServiceOf names the service behind a host: Tucows gives each of its registrars a host of its own
// and counts them together.
func rdapServiceOf(host string) string {
	service := strings.ToLower(strings.TrimSpace(host))
	name := service
	if h, _, err := net.SplitHostPort(service); err == nil {
		name = h
	}
	if root := companyRegistrableDomain(name); root != "" && net.ParseIP(name) == nil {
		return root
	}
	return service
}

func (l *rdapHostLimiter) coolDown(host string, wait time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if next := time.Now().Add(wait); next.After(l.until[rdapServiceOf(host)]) {
		l.until[rdapServiceOf(host)] = next
	}
}

func (l *rdapHostLimiter) waitFor(host string) time.Duration {
	l.mu.Lock()
	defer l.mu.Unlock()
	return time.Until(l.until[rdapServiceOf(host)])
}

func newRDAPHostLimiter() *rdapHostLimiter {
	return &rdapHostLimiter{hosts: make(map[string]chan struct{}), until: make(map[string]time.Time)}
}

func (l *rdapHostLimiter) acquire(ctx context.Context, host string) (func(), error) {
	key := strings.ToLower(strings.TrimSpace(host))
	l.mu.Lock()
	sem := l.hosts[key]
	if sem == nil {
		sem = make(chan struct{}, rdapPerRegistryAtOnce)
		l.hosts[key] = sem
	}
	l.mu.Unlock()
	select {
	case sem <- struct{}{}:
		return func() { <-sem }, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

type rdapDocument struct {
	Events      []rdapEvent      `json:"events"`
	Entities    []rdapEntity     `json:"entities"`
	Links       []rdapLink       `json:"links"`
	Nameservers []rdapNameserver `json:"nameservers"`
	Remarks     []rdapRemark     `json:"remarks"`
	Notices     []rdapRemark     `json:"notices"`
}

type rdapEvent struct {
	EventAction string `json:"eventAction"`
	EventDate   string `json:"eventDate"`
}

type rdapEntity struct {
	Roles      []string      `json:"roles"`
	VCardArray []interface{} `json:"vcardArray"`
	Entities   []rdapEntity  `json:"entities"`
	Links      []rdapLink    `json:"links"`
	Remarks    []rdapRemark  `json:"remarks"`
}

type rdapLink struct {
	Rel  string `json:"rel"`
	Href string `json:"href"`
	Type string `json:"type"`
}

type rdapNameserver struct {
	LDHName string `json:"ldhName"`
}

type rdapRemark struct {
	Title       string   `json:"title"`
	Description []string `json:"description"`
}

// fetchRDAPDocument retrieves and decodes one RDAP JSON document with retries, 5xx backoff,
// per-host concurrency limiting, 1 MB cap, and strict HTTPS/egress checks. A service that limits us
// is not asked again before its time: the caller gets errRDAPRateLimited and comes back later.
func fetchRDAPDocument(ctx context.Context, client *http.Client, limiter *rdapHostLimiter, rawURL string) (*rdapDocument, bool, error) {
	if err := validateRDAPURL(ctx, rawURL); err != nil {
		return nil, false, err
	}
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return nil, false, err
	}

	var lastErr error
	for attempt := 0; attempt < rdapAttempts; attempt++ {
		if ctx.Err() != nil {
			return nil, false, ctx.Err()
		}
		release, acqErr := limiter.acquire(ctx, parsed.Host)
		if acqErr != nil {
			return nil, false, acqErr
		}
		if limiter.waitFor(parsed.Host) > 0 {
			release()
			return nil, false, errRDAPRateLimited
		}
		doc, notFound, retryable, waitHint, reqErr := fetchRDAPOnce(ctx, client, rawURL)
		release()
		if reqErr == nil {
			return doc, notFound, nil
		}
		if errors.Is(reqErr, errRDAPRateLimited) {
			limiter.coolDown(parsed.Host, waitHint)
			return nil, false, reqErr
		}
		lastErr = reqErr
		if !retryable || attempt == rdapAttempts-1 || ctx.Err() != nil {
			return nil, false, lastErr
		}
		wait := time.Duration(attempt+1) * rdapRetryWait
		if waitHint > wait {
			wait = waitHint
		}
		if sleepCtx(ctx, wait) != nil {
			return nil, false, ctx.Err()
		}
	}
	return nil, false, lastErr
}

func fetchRDAPOnce(ctx context.Context, client *http.Client, rawURL string) (doc *rdapDocument, notFound, retryable bool, waitHint time.Duration, err error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, false, false, 0, err
	}
	req.Header.Set("Accept", "application/rdap+json, application/json")
	req.Header.Set("User-Agent", rdapUserAgent)

	resp, err := client.Do(req)
	if err != nil {
		if errors.Is(err, ErrBlockedDestination) {
			return nil, false, false, 0, err
		}
		return nil, false, true, 0, err
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotFound {
		return nil, true, false, 0, nil
	}
	if resp.StatusCode == http.StatusTooManyRequests {
		wait := rdapCooldownDefault
		if secs, convErr := strconv.Atoi(strings.TrimSpace(resp.Header.Get("Retry-After"))); convErr == nil && secs > 0 {
			wait = time.Duration(secs)*time.Second + rdapRetryWait/2
		}
		if wait > rdapCooldownMax {
			wait = rdapCooldownMax
		}
		return nil, false, true, wait, errRDAPRateLimited
	}
	if resp.StatusCode >= 500 {
		return nil, false, true, 2 * rdapRetryWait, fmt.Errorf("RDAP server error (%d)", resp.StatusCode)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, false, false, 0, fmt.Errorf("RDAP returned status %d", resp.StatusCode)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, rdapMaxBodyBytes+1))
	if err != nil {
		return nil, false, true, 0, err
	}
	if len(body) > rdapMaxBodyBytes {
		return nil, false, false, 0, fmt.Errorf("RDAP answer exceeds %d bytes", rdapMaxBodyBytes)
	}

	var parsed rdapDocument
	if err := json.Unmarshal(body, &parsed); err != nil {
		return nil, false, false, 0, fmt.Errorf("decode RDAP JSON: %w", err)
	}
	return &parsed, false, false, 0, nil
}

// hiddenOwnerPhrases are phrases used by privacy/proxy services and GDPR redactions that never
// represent a real company name.
var hiddenOwnerPhrases = []string{
	"redacted",
	"privacy",
	"proxy",
	"whoisguard",
	"whoisprotect",
	"withheld",
	"not published",
	"not disclosed",
	"data protected",
	"gdpr",
	"statutory masking",
	"masked",
	"private registration",
	"domains by proxy",
	"contact privacy",
	"perfect privacy",
	"identity protect",
	"registration private",
	"registrant private",
	"anonymized",
	"anonymous",
	"on behalf of",
	"c/o whois",
	"select request email",
	"personal data",
	"not available",
	"non-public",
	"private customer",
	"private person",
	"private individual",
	"whois agent",
	"domain admin",
	"domain administrator",
	"dns admin",
	"hostmaster",
	"super privacy",
	"private by design",
	"персональн", // "protection of personal data" in Ukrainian and Russian records
}

func isHiddenOwner(raw string) bool {
	s := strings.ToLower(strings.Join(strings.Fields(raw), " "))
	if s == "" {
		return false
	}
	if s == "none" || s == "n/a" || s == "na" || s == "-" || s == "unknown" || s == "private" {
		return true
	}
	for _, phrase := range hiddenOwnerPhrases {
		if strings.Contains(s, phrase) {
			return true
		}
	}
	return false
}

func extractVCardFields(vcard []interface{}) (fn, org string) {
	if len(vcard) < 2 {
		return "", ""
	}
	props, ok := vcard[1].([]interface{})
	if !ok {
		return "", ""
	}
	readVal := func(v interface{}) string {
		switch t := v.(type) {
		case string:
			return strings.TrimSpace(t)
		case []interface{}:
			for _, part := range t {
				if s, ok := part.(string); ok && strings.TrimSpace(s) != "" {
					return strings.TrimSpace(s)
				}
			}
		}
		return ""
	}
	for _, rawProp := range props {
		arr, ok := rawProp.([]interface{})
		if !ok || len(arr) < 4 {
			continue
		}
		name, _ := arr[0].(string)
		switch strings.ToLower(strings.TrimSpace(name)) {
		case "fn":
			if fn == "" {
				fn = readVal(arr[3])
			}
		case "org":
			if org == "" {
				org = readVal(arr[3])
			}
		}
	}
	return fn, org
}

func hasRole(roles []string, want string) bool {
	for _, r := range roles {
		if strings.EqualFold(strings.TrimSpace(r), want) {
			return true
		}
	}
	return false
}

func remarksIndicateRedaction(remarks []rdapRemark) bool {
	for _, rm := range remarks {
		if isHiddenOwner(rm.Title) {
			return true
		}
		for _, d := range rm.Description {
			low := strings.ToLower(d)
			if strings.Contains(low, "redacted") || strings.Contains(low, "privacy") ||
				strings.Contains(low, "not disclosed") || strings.Contains(low, "not published") {
				return true
			}
		}
	}
	return false
}

func parseRDAPDocument(doc *rdapDocument, queriedURL string) (owner string, ownerHidden bool, registrar, since, relatedURL string, rdapNS []string) {
	if doc == nil {
		return
	}
	for _, ev := range doc.Events {
		if strings.EqualFold(strings.TrimSpace(ev.EventAction), "registration") {
			if d := parseCTLCertDate(ev.EventDate); d != "" {
				since = d
				break
			}
		}
	}

	pickRelated := func(links []rdapLink) string {
		var fallback string
		for _, l := range links {
			if !strings.EqualFold(strings.TrimSpace(l.Rel), "related") {
				continue
			}
			href := strings.TrimSpace(l.Href)
			if href == "" || href == queriedURL {
				continue
			}
			if strings.Contains(strings.ToLower(l.Type), "rdap") || strings.Contains(strings.ToLower(l.Type), "json") {
				return href
			}
			if fallback == "" {
				fallback = href
			}
		}
		return fallback
	}
	relatedURL = pickRelated(doc.Links)

	var walk func(entities []rdapEntity)
	walk = func(entities []rdapEntity) {
		for _, ent := range entities {
			fn, org := extractVCardFields(ent.VCardArray)
			if hasRole(ent.Roles, "registrant") {
				// Prefer a readable organization over personal fn so GDPR-redacted fn does not
				// hide a published company organization name.
				if owner == "" {
					switch {
					case org != "" && !isHiddenOwner(org):
						owner = org
						ownerHidden = false
					case fn != "" && !isHiddenOwner(fn):
						owner = fn
						ownerHidden = false
					case isHiddenOwner(org) || isHiddenOwner(fn) || remarksIndicateRedaction(ent.Remarks):
						ownerHidden = true
					}
				}
			}
			if hasRole(ent.Roles, "registrar") {
				if registrar == "" {
					if fn != "" {
						registrar = fn
					} else if org != "" {
						registrar = org
					}
				}
				if relatedURL == "" {
					relatedURL = pickRelated(ent.Links)
				}
			}
			if len(ent.Entities) > 0 {
				walk(ent.Entities)
			}
		}
	}
	walk(doc.Entities)

	if owner == "" && !ownerHidden && remarksIndicateRedaction(doc.Remarks) {
		ownerHidden = true
	}

	seenNS := map[string]bool{}
	for _, ns := range doc.Nameservers {
		host := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(ns.LDHName), "."))
		if host != "" && !seenNS[host] {
			seenNS[host] = true
			rdapNS = append(rdapNS, host)
		}
	}
	slices.Sort(rdapNS)
	return
}

// rdapPending is a lookup that a service refused for now because we asked too often.
type rdapPending struct {
	domain    string
	url       string
	registrar bool // only the owner at the registrar is missing
}

// lookupDomainRecord fetches RDAP registration details (following at most one registrar related
// link when the registry names no owner) and DNS name servers for a single root domain. The second
// answer is what still has to be asked, or nil.
func lookupDomainRecord(ctx context.Context, client *http.Client, limiter *rdapHostLimiter, services map[string]string, domain string) (InvestigateRecords, *rdapPending) {
	rec := InvestigateRecords{
		State:       "unknown",
		NameServers: []string{},
	}

	// Name servers come from the container's normal DNS.
	if nsRecords, err := lookupDomainNS(ctx, domain); err == nil && len(nsRecords) > 0 {
		seen := map[string]bool{}
		for _, ns := range nsRecords {
			if ns == nil {
				continue
			}
			host := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(ns.Host), "."))
			if host != "" && !seen[host] {
				seen[host] = true
				rec.NameServers = append(rec.NameServers, host)
			}
		}
		slices.Sort(rec.NameServers)
	}

	baseURL := rdapServiceURLForDomain(services, domain)
	if baseURL == "" {
		return rec, nil
	}
	queryURL := baseURL + "/domain/" + url.PathEscape(strings.ToLower(strings.TrimSpace(domain)))
	doc, notFound, err := fetchRDAPDocument(ctx, client, limiter, queryURL)
	if errors.Is(err, errRDAPRateLimited) {
		return rec, &rdapPending{domain: domain, url: queryURL}
	}
	if err != nil {
		log.Printf("[INVESTIGATE-RECORDS] [WARN] RDAP lookup failed for %s: %v", domain, err)
		return rec, nil
	}
	if notFound {
		rec.State = "not_registered"
		return rec, nil
	}

	rec.State = "registered"
	owner, ownerHidden, registrar, since, relatedURL, rdapNS := parseRDAPDocument(doc, queryURL)
	rec.Owner = owner
	rec.OwnerHidden = ownerHidden
	rec.Registrar = registrar
	rec.Since = since
	if len(rec.NameServers) == 0 && len(rdapNS) > 0 {
		rec.NameServers = rdapNS
	}

	// Follow the one related link to the registrar when the registry names no owner.
	if rec.Owner == "" && relatedURL != "" {
		if readRegistrarRecord(ctx, client, limiter, relatedURL, domain, &rec) {
			return rec, &rdapPending{domain: domain, url: relatedURL, registrar: true}
		}
	}

	return rec, nil
}

// readRegistrarRecord adds what the registrar knows to rec. It reports whether the registrar wants to
// be asked again later.
func readRegistrarRecord(ctx context.Context, client *http.Client, limiter *rdapHostLimiter, rawURL, domain string, rec *InvestigateRecords) bool {
	doc, notFound, err := fetchRDAPDocument(ctx, client, limiter, rawURL)
	rec.OwnerUnread = err != nil && !rec.OwnerHidden
	if errors.Is(err, errRDAPRateLimited) {
		return true
	}
	if err != nil {
		log.Printf("[INVESTIGATE-RECORDS] [WARN] Registrar RDAP lookup failed for %s (%s): %v", domain, rawURL, err)
		return false
	}
	if notFound || doc == nil {
		return false
	}
	owner, hidden, registrar, since, _, nameServers := parseRDAPDocument(doc, rawURL)
	if owner != "" {
		rec.Owner = owner
		rec.OwnerHidden = false
	} else if hidden {
		rec.OwnerHidden = true
	}
	if rec.Registrar == "" && registrar != "" {
		rec.Registrar = registrar
	}
	if rec.Since == "" && since != "" {
		rec.Since = since
	}
	if len(rec.NameServers) == 0 && len(nameServers) > 0 {
		rec.NameServers = nameServers
	}
	return false
}

// rdapLateReader asks the services that limited us again, each at the pace it allows.
type rdapLateReader struct {
	client   *http.Client
	limiter  *rdapHostLimiter
	services map[string]string
	pending  []rdapPending
}

// read returns the records it could complete, keyed by domain. It ends when all are read, when ctx ends
// or after rdapWaitAtMost. records holds what is known so far about each pending domain.
func (l *rdapLateReader) read(ctx context.Context, records map[string]InvestigateRecords, onRead func(done, total int)) map[string]InvestigateRecords {
	ctx, cancel := context.WithTimeout(ctx, rdapWaitAtMost)
	defer cancel()

	var mu sync.Mutex
	done, total := 0, len(l.pending)
	out := make(map[string]InvestigateRecords, total)
	pending := l.pending
	for len(pending) > 0 && ctx.Err() == nil {
		queues := map[string][]rdapPending{}
		for _, p := range pending {
			host := ""
			if u, err := url.Parse(p.url); err == nil {
				host = u.Host
			}
			queues[rdapServiceOf(host)] = append(queues[rdapServiceOf(host)], p)
		}
		var next []rdapPending
		var wg sync.WaitGroup
		for service, queue := range queues {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for len(queue) > 0 {
					if wait := l.limiter.waitFor(service); wait > 0 && sleepCtx(ctx, wait) != nil {
						return
					}
					if ctx.Err() != nil {
						return
					}
					p := queue[0]
					mu.Lock()
					rec := records[p.domain]
					mu.Unlock()
					var again *rdapPending
					if p.registrar {
						if readRegistrarRecord(ctx, l.client, l.limiter, p.url, p.domain, &rec) {
							again = &p
						}
					} else {
						rec, again = lookupDomainRecord(ctx, l.client, l.limiter, l.services, p.domain)
					}
					if again != nil && again.url == p.url {
						continue
					}
					if ctx.Err() != nil {
						return
					}
					queue = queue[1:]
					mu.Lock()
					out[p.domain] = rec
					if again != nil {
						records[p.domain] = rec
						next = append(next, *again)
					} else {
						done++
						if onRead != nil {
							onRead(done, total)
						}
					}
					mu.Unlock()
				}
			}()
		}
		wg.Wait()
		pending = next
	}
	return out
}

// domainPhase1Result holds public-record, DNS IP, and ASN lookups for one domain.
type domainPhase1Result struct {
	IPAddress string
	IPErr     error
	Records   InvestigateRecords
	ASN       *InvestigateASN
}

// fetchPublicRecordsForDomains runs Phase 1 across domains (at most 24 domains at once, at most 4
// requests at once per RDAP registry, and ASN lookup once per unique IP at most 2 at once). The lookups
// that a registry or registrar refused for now come back in the second answer. extraDomain goes first,
// because everything else is compared with it.
func fetchPublicRecordsForDomains(
	ctx context.Context,
	domains []string,
	extraDomain string,
	onProgress func(done int, domain string),
) (map[string]domainPhase1Result, *rdapLateReader) {
	all := make([]string, 0, len(domains)+1)
	seen := make(map[string]bool, len(domains)+1)
	for _, d := range append([]string{extraDomain}, domains...) {
		if d != "" && !seen[d] {
			seen[d] = true
			all = append(all, d)
		}
	}

	out := make(map[string]domainPhase1Result, len(all))
	late := &rdapLateReader{}
	if len(all) == 0 {
		return out, late
	}

	services, err := getRDAPBootstrap(ctx)
	if err != nil {
		log.Printf("[INVESTIGATE-RECORDS] [WARN] Could not load IANA RDAP list: %v", err)
		services = map[string]string{}
	}

	client := rdapHTTPClient()
	limiter := newRDAPHostLimiter()
	late.client, late.limiter, late.services = client, limiter, services

	var mu sync.Mutex
	doneCount := 0
	uniqueIPSet := map[string]bool{}
	domainSet := map[string]bool{}
	for _, d := range domains {
		domainSet[d] = true
	}

	eachAtOnce(ctx, all, rdapDomainsAtOnce, func(domain string) {
		if ctx.Err() != nil {
			return
		}
		var ipStr string
		ips, ipErr := lookupDomainIPs(ctx, domain)
		if ipErr == nil && len(ips) > 0 {
			ipStr = ips[0].IP.String()
		}
		rec, pending := lookupDomainRecord(ctx, client, limiter, services, domain)

		mu.Lock()
		if pending != nil {
			late.pending = append(late.pending, *pending)
		}
		out[domain] = domainPhase1Result{
			IPAddress: ipStr,
			IPErr:     ipErr,
			Records:   rec,
		}
		if ipStr != "" {
			uniqueIPSet[ipStr] = true
		}
		if domainSet[domain] {
			doneCount++
			if onProgress != nil {
				onProgress(doneCount, domain)
			}
		}
		mu.Unlock()
	})

	if ctx.Err() == nil && len(uniqueIPSet) > 0 {
		// The domains are all counted by now, so the last lookups need a name of their own.
		if onProgress != nil {
			onProgress(doneCount, "network owners")
		}
		uniqueIPs := make([]string, 0, len(uniqueIPSet))
		for ip := range uniqueIPSet {
			uniqueIPs = append(uniqueIPs, ip)
		}
		slices.Sort(uniqueIPs)

		asnByIP := make(map[string]*InvestigateASN, len(uniqueIPs))
		var asnMu sync.Mutex
		eachAtOnce(ctx, uniqueIPs, 2, func(ip string) {
			if ctx.Err() != nil {
				return
			}
			info := getASNInfoForIP(ctx, ip)
			if info != nil {
				asnMu.Lock()
				asnByIP[ip] = info
				asnMu.Unlock()
			}
		})
		for domain, entry := range out {
			if entry.IPAddress != "" {
				if info := asnByIP[entry.IPAddress]; info != nil {
					entry.ASN = info
					out[domain] = entry
				}
			}
		}
	}

	return out, late
}
