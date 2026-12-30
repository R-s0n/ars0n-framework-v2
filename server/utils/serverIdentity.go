package utils

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
)

// A port scan finds servers by address, and an address says nothing to a person who has to pick one. This
// file finds out who a server is: the names in its certificate and in reverse DNS, whether they lead back
// to it, what it shows when it is asked for such a name, and where its page sends the browser.
//
// Every request goes to the server itself. A page that sends the browser to another host is noted, not
// followed there.

// serverIdentity is stored in target_urls.identity.
type serverIdentity struct {
	IP        string       `json:"ip,omitempty"`
	CertNames []string     `json:"cert_names,omitempty"`
	Names     []serverName `json:"names,omitempty"`
	// ByName is the page the server shows only when it is asked for a name in its certificate.
	ByName *namedPage `json:"by_name,omitempty"`
	// NextHost is the first other host the page sends the browser to. SignsInThere is set when that is to
	// sign in.
	NextHost     string    `json:"next_host,omitempty"`
	SignsInThere bool      `json:"signs_in_there,omitempty"`
	SignIn       bool      `json:"sign_in,omitempty"`
	Gateway      string    `json:"gateway,omitempty"`
	CheckedAt    time.Time `json:"checked_at"`
}

type serverName struct {
	Name   string   `json:"name"`
	Source string   `json:"source"` // address, certificate, page or reverse_dns
	LeadTo []string `json:"leads_to,omitempty"`
	// LeadsHere is set when the name leads to this server and to no other.
	LeadsHere bool `json:"leads_here"`
}

type namedPage struct {
	Name    string              `json:"name"`
	Status  int                 `json:"status"`
	Title   string              `json:"title,omitempty"`
	Headers map[string][]string `json:"headers,omitempty"`
	Body    string              `json:"body,omitempty"`
}

// browserUserAgent is what the framework calls itself when it opens a page the way a person would.
const browserUserAgent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36"

const (
	identityPageLimit  = 64 * 1024
	identityHops       = 6
	identityNamesAsked = 3
	identityNamesKept  = 20
	identityAtOnce     = 5
)

// ownName is the name that leads exactly to this server, or "". One from the certificate comes first,
// because that is the one people use.
func (id *serverIdentity) ownName() string {
	if id == nil {
		return ""
	}
	for _, source := range []string{"address", "certificate", "page", "reverse_dns"} {
		for _, n := range id.Names {
			if n.Source == source && n.LeadsHere {
				return n.Name
			}
		}
	}
	return ""
}

// elsewhere is the certificate name that leads to another server, or nil.
func (id *serverIdentity) elsewhere() *serverName {
	if id == nil {
		return nil
	}
	var found *serverName
	for i, n := range id.Names {
		if n.Source != "certificate" {
			continue
		}
		if n.LeadsHere {
			return nil
		}
		if found == nil && len(n.LeadTo) > 0 {
			found = &id.Names[i]
		}
	}
	return found
}

// testAddress is where tests of a found server go. A name that leads exactly here takes the place of the
// address. Any other name stays off: it would send the tests to another machine. The server is then asked
// for that name at its own address, which is askFor.
func (id *serverIdentity) testAddress(found string) (address, askFor string) {
	u, err := url.Parse(found)
	if id == nil || err != nil || !isIPLiteralHost(u.Hostname()) {
		return found, ""
	}
	if name := id.ownName(); name != "" {
		if port := u.Port(); port != "" {
			u.Host = net.JoinHostPort(name, port)
		} else {
			u.Host = name
		}
		u.Host = withoutDefaultPort(u.Scheme, u.Host)
		return u.String(), ""
	}
	if id.ByName != nil {
		return found, id.ByName.Name
	}
	return found, ""
}

// ---------------------------------------------------------------------------
// Names
// ---------------------------------------------------------------------------

var (
	lookupAddresses = func(ctx context.Context, name string) ([]string, error) {
		return net.DefaultResolver.LookupHost(ctx, name)
	}
	lookupNames = func(ctx context.Context, ip string) ([]string, error) {
		return net.DefaultResolver.LookupAddr(ctx, ip)
	}
)

// leadsTo asks DNS where a name leads. here is set when that is this server and no other.
func leadsTo(ctx context.Context, name, ip string) (addresses []string, here bool) {
	ctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	all, err := lookupAddresses(ctx, name)
	if err != nil {
		return nil, false
	}
	wantsV4 := net.ParseIP(ip).To4() != nil
	for _, address := range all {
		if parsed := net.ParseIP(address); parsed != nil && (parsed.To4() != nil) == wantsV4 {
			addresses = append(addresses, parsed.String())
		}
	}
	slices.Sort(addresses)
	addresses = slices.Compact(addresses)
	return addresses, len(addresses) == 1 && net.ParseIP(ip).Equal(net.ParseIP(addresses[0]))
}

// isProviderName reports whether a reverse name only spells out the address, as those that a provider gives
// all its customers do. It says nothing about the server.
func isProviderName(name, ip string) bool {
	v4 := net.ParseIP(ip).To4()
	if v4 == nil {
		return false
	}
	numbers := regexp.MustCompile(`\d+`).FindAllString(name, -1)
	for _, octet := range strings.Split(v4.String(), ".") {
		at := slices.IndexFunc(numbers, func(n string) bool { return strings.TrimLeft(n, "0") == strings.TrimLeft(octet, "0") })
		if at < 0 {
			return false
		}
		numbers = slices.Delete(numbers, at, at+1)
	}
	return true
}

func isServerName(name string) bool { return IsValidHostname(name) && !isIPLiteralHost(name) }

// certificateNames are the names a server's certificate is made for, without duplicates.
func certificateNames(state *tls.ConnectionState) []string {
	if state == nil || len(state.PeerCertificates) == 0 {
		return nil
	}
	cert := state.PeerCertificates[0]
	var names []string
	for _, name := range append([]string{cert.Subject.CommonName}, cert.DNSNames...) {
		name = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(name), "."))
		// Whoever runs the server chose these, and some end up in the arguments of a tool.
		if !isServerName(strings.TrimPrefix(name, "*.")) || slices.Contains(names, name) {
			continue
		}
		if names = append(names, name); len(names) == identityNamesKept {
			break
		}
	}
	return names
}

func certificateCovers(names []string, host string) bool {
	return slices.ContainsFunc(names, func(name string) bool {
		if name == host {
			return true
		}
		_, parent, _ := strings.Cut(host, ".")
		wildcard, ok := strings.CutPrefix(name, "*.")
		return ok && wildcard == parent
	})
}

// ---------------------------------------------------------------------------
// The page
// ---------------------------------------------------------------------------

// serverPage is where a server's front page ends, as far as it can be followed on the server itself.
type serverPage struct {
	first    int // the answer to the first request
	status   int
	title    string
	path     string
	headers  http.Header
	body     string
	nextHost string
	nextURL  string
	cookies  []string
	names    []string // in the certificate
	ip       string
}

func (p serverPage) shows() bool {
	return p.status >= 200 && p.status < 400 || p.status == http.StatusUnauthorized
}

var (
	scriptRedirectRe = regexp.MustCompile(`(?i)location(?:\.href)?\s*(?:=|\.replace\(|\.assign\()\s*["']([^"']+)["']`)
	metaRefreshRe    = regexp.MustCompile(`(?i)<meta[^>]+http-equiv\s*=\s*["']?refresh["']?[^>]+url\s*=\s*['"]?([^"'>\s]+)`)
	formElsewhereRe  = regexp.MustCompile(`(?i)<form[^>]+action\s*=\s*["'](https?://[^"']+)["']`)
	submitsItselfRe  = regexp.MustCompile(`(?i)\.submit\(\)`)
	signInPlaceRe    = regexp.MustCompile(`(?i)saml|sso|/idp|adfs|oauth|openid|authorize|log-?[io]n|sign-?in|\bauth`)
	signInTitleRe    = regexp.MustCompile(`(?i)\blog[ -]?[io]n\b|\bsign[ -]?in\b|\bsso\b|\bAAA\b`)
)

// pageGoesTo is where a page sends the browser by itself, or "".
func pageGoesTo(status int, headers http.Header, body string) string {
	if status >= 300 && status < 400 {
		return headers.Get("Location")
	}
	if m := metaRefreshRe.FindStringSubmatch(body); m != nil {
		return m[1]
	}
	// A long page has scripts that go somewhere on a click. One that only sends the browser on is short.
	if len(body) < 4096 {
		if m := scriptRedirectRe.FindStringSubmatch(body); m != nil {
			return m[1]
		}
	}
	if submitsItselfRe.MatchString(body) {
		if m := formElsewhereRe.FindStringSubmatch(body); m != nil {
			return m[1]
		}
	}
	return ""
}

// readServerPage opens address, and with askFor asks the same server for that name. It follows the page
// while it stays on the server.
func readServerPage(ctx context.Context, address, askFor string, scope *ScanScope) (page serverPage, err error) {
	start, err := url.Parse(address)
	if err != nil {
		return page, err
	}
	if start.Path == "" {
		start.Path = "/"
	}
	jar, _ := cookiejar.New(nil)
	var reached atomic.Value // a connection can still open after the request gave up
	defer func() { page.ip, _ = reached.Load().(string) }()
	dial := TargetEgressDialContext(&net.Dialer{Timeout: 8 * time.Second})
	server := hostPortOf(address)
	client := NewNoFollowClient(&http.Client{
		Timeout: 12 * time.Second,
		Jar:     jar,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				conn, err := dial(ctx, network, server)
				if err == nil {
					ip, _, _ := net.SplitHostPort(conn.RemoteAddr().String())
					reached.Store(ip)
				}
				return conn, err
			},
			TLSClientConfig:   &tls.Config{InsecureSkipVerify: true}, // the certificate is what gets looked at
			DisableKeepAlives: true,
		},
	})

	at := start
	if askFor != "" {
		named := *start
		named.Host = askFor
		if port := start.Port(); port != "" {
			named.Host = net.JoinHostPort(askFor, port)
		}
		at = &named
	}
	home := at.Hostname()
	for hop := 0; hop < identityHops; hop++ {
		// The scope is asked about the address the request really goes to.
		real := *at
		real.Host = start.Host
		if scope != nil && !scope.AllowsURL(real.String()) {
			return page, nil
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, at.String(), nil)
		if err != nil {
			return page, err
		}
		req.Header.Set("User-Agent", browserUserAgent)
		req.Header.Set("Accept", "text/html,application/xhtml+xml,*/*;q=0.8")
		if err := labelRequest(ctx, req); err != nil {
			return page, err
		}
		resp, err := client.Do(req)
		if err != nil {
			if page.first > 0 {
				return page, nil // what was seen before that still counts
			}
			return page, err
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, identityPageLimit))
		resp.Body.Close()
		if page.first == 0 {
			page.first, page.names = resp.StatusCode, certificateNames(resp.TLS)
		}
		page.status, page.path, page.headers = resp.StatusCode, at.EscapedPath(), resp.Header
		page.body = SanitizeResponse(body)
		page.cookies = append(page.cookies, resp.Header.Values("Set-Cookie")...)
		if title := extractTitle(page.body); title != "" {
			page.title = title
		}
		next := pageGoesTo(resp.StatusCode, resp.Header, page.body)
		if next == "" {
			return page, nil
		}
		to, err := at.Parse(strings.ReplaceAll(next, "&amp;", "&"))
		if err != nil || to.Scheme != "http" && to.Scheme != "https" {
			return page, nil
		}
		if host := strings.ToLower(to.Hostname()); host != home && host != start.Hostname() {
			page.nextHost, page.nextURL = host, to.String()
			return page, nil
		}
		if hostPortOf(to.String()) != hostPortOf(at.String()) && to.Port() != at.Port() {
			return page, nil // another port is another server
		}
		at = to
	}
	return page, nil
}

// signsIn reports whether a page is there to sign in on, or sends the browser somewhere to do so.
func (p serverPage) signsIn() bool {
	return roiPasswordInputRe.MatchString(p.body) || roiHasLoginForm(p.body) ||
		signInTitleRe.MatchString(p.title) || p.gateway() != "" && signInPlaceRe.MatchString(p.path) || p.signsInThere()
}

func (p serverPage) signsInThere() bool {
	return p.nextURL != "" && signInPlaceRe.MatchString(p.nextURL)
}

// serverGateways are the products that let a company's people in from outside, and a sign of each on the
// page, in its path or in its cookies.
var serverGateways = []struct {
	name string
	sign *regexp.Regexp
}{
	{"NetScaler", regexp.MustCompile(`(?i)netscaler|citrix gateway|/vpn/index\.html|/logon/LogonPoint|NSC_(AAAC|TMAS|TMAA|TASS)`)},
	{"Cisco VPN", regexp.MustCompile(`(?i)/\+CSCO[EUTL]\+/|\bwebvpn(login|context|Lang|_portal)?\s*=`)},
	{"Fortinet", regexp.MustCompile(`(?i)/remote/login|fgt_lang|ftnt-fortinet|SVPNCOOKIE`)},
	{"Palo Alto GlobalProtect", regexp.MustCompile(`(?i)/global-protect/|globalprotect portal`)},
	{"Ivanti Connect Secure", regexp.MustCompile(`(?i)/dana-na/|DSSignInURL|pulse connect secure|ivanti connect secure`)},
	{"F5 BIG-IP", regexp.MustCompile(`(?i)/my\.policy|LastMRH_Session|F5_ST=`)},
	{"SonicWall", regexp.MustCompile(`(?i)sonicwall|/cgi-bin/welcome|(?m:^swap=)`)},
	{"Check Point", regexp.MustCompile(`(?i)/sslvpn/Login|check point mobile`)},
	{"Omnissa Horizon", regexp.MustCompile(`(?i)vmware horizon|omnissa horizon|/portal/webclient`)},
	{"Outlook on the web", regexp.MustCompile(`(?i)/owa/auth|X-OWA-Version`)},
}

func (p serverPage) gateway() string {
	head := p.body[:min(len(p.body), 16*1024)]
	seen := strings.Join(append([]string{p.path, p.title, head}, p.cookies...), "\n")
	for name := range p.headers {
		seen += "\n" + name
	}
	for _, g := range serverGateways {
		if g.sign.MatchString(seen) {
			return g.name
		}
	}
	return ""
}

// identifyServer finds out who the server at address is.
func identifyServer(ctx context.Context, address string, scope *ScanScope) (*serverIdentity, error) {
	u, err := url.Parse(address)
	if err != nil || u.Hostname() == "" {
		return nil, errors.New("not an address")
	}
	page, err := readServerPage(ctx, address, "", scope)
	if err != nil && len(page.names) == 0 {
		return nil, err
	}
	host := strings.ToLower(u.Hostname())
	id := &serverIdentity{IP: page.ip, CertNames: page.names, CheckedAt: time.Now().UTC()}
	byAddress := isIPLiteralHost(host)
	if byAddress {
		id.IP = net.ParseIP(host).String()
	}
	add := func(name, source string) {
		if slices.ContainsFunc(id.Names, func(n serverName) bool { return n.Name == name }) || len(id.Names) >= identityNamesKept {
			return
		}
		to, here := leadsTo(ctx, name, id.IP)
		id.Names = append(id.Names, serverName{Name: name, Source: source, LeadTo: to, LeadsHere: here})
	}
	if !byAddress {
		// A host that was found by name is that name, wherever else it leads.
		to, _ := leadsTo(ctx, host, id.IP)
		id.Names = append(id.Names, serverName{Name: host, Source: "address", LeadTo: to, LeadsHere: true})
	}
	if byAddress || !certificateCovers(page.names, host) {
		for _, name := range page.names {
			if !strings.HasPrefix(name, "*.") {
				add(name, "certificate")
			}
		}
	}
	if byAddress {
		lookup, cancel := context.WithTimeout(ctx, 6*time.Second)
		reverse, _ := lookupNames(lookup, id.IP)
		cancel()
		for _, name := range reverse {
			name = strings.ToLower(strings.TrimSuffix(name, "."))
			if isServerName(name) && !isProviderName(name, id.IP) {
				add(name, "reverse_dns")
			}
		}
	}

	// A server for several sites answers with an error when nobody says which one. The names tell which.
	seen := page
	if !page.shows() {
		asked := 0
		for _, n := range id.Names {
			if n.Source == "address" || asked == identityNamesAsked || scope.denies(n.Name) {
				continue
			}
			asked++
			named, err := readServerPage(ctx, address, n.Name, scope)
			if err != nil || !named.shows() {
				continue
			}
			seen = named
			id.ByName = &namedPage{Name: n.Name, Status: named.status, Title: named.title,
				Headers: named.headers, Body: named.body}
			break
		}
	}
	// A page that sends the browser to a name of this same server only tells its name.
	if next := seen.nextHost; byAddress && isServerName(next) && !scope.denies(next) {
		if to, here := leadsTo(ctx, next, id.IP); here {
			if !slices.ContainsFunc(id.Names, func(n serverName) bool { return n.Name == next }) {
				id.Names = append(id.Names, serverName{Name: next, Source: "page", LeadTo: to, LeadsHere: true})
			}
			seen.nextHost, seen.nextURL = "", ""
			if named, err := readServerPage(ctx, address, next, scope); err == nil {
				seen = named
			}
		}
	}
	id.SignIn, id.Gateway = seen.signsIn(), seen.gateway()
	if hostIsSyntacticallyValid(seen.nextHost) && seen.nextHost != wwwTwin(host) {
		id.NextHost, id.SignsInThere = seen.nextHost, seen.signsInThere()
	}
	return id, nil
}

// denies reports whether a scope rule shuts a name out. A server is then not asked for it either.
func (s *ScanScope) denies(name string) bool {
	return s != nil && s.Decide(name).Reason == "rule_deny"
}

// ---------------------------------------------------------------------------
// The step in the metadata scans
// ---------------------------------------------------------------------------

// identifyServers finds out who the servers are, stores it with each and returns it by address. progress is
// called after each one.
func identifyServers(ctx context.Context, scopeTargetID string, urls []string, scope *ScanScope, progress func(done int, address string)) map[string]*serverIdentity {
	ctx = WithTargetHTTP(ctx, scopeTargetID)
	found := make(map[string]*serverIdentity, len(urls))
	var mu sync.Mutex
	var wg sync.WaitGroup
	slots := make(chan struct{}, identityAtOnce)
	done := 0
	for _, address := range urls {
		slots <- struct{}{}
		if ctx.Err() != nil {
			<-slots
			break
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() { <-slots }()
			id, err := identifyServer(ctx, address, scope)
			if err != nil {
				log.Printf("[INFO] Who %s is could not be found out: %v", address, err)
			} else if err := storeServerIdentity(scopeTargetID, address, id); err != nil {
				log.Printf("[ERROR] Failed to store who %s is: %v", address, err)
			}
			mu.Lock()
			defer mu.Unlock()
			if id != nil {
				found[address] = id
			}
			done++
			if progress != nil {
				progress(done, address)
			}
		}()
	}
	wg.Wait()
	if ctx.Err() == nil {
		if err := linkTargetAddresses(context.Background(), scopeTargetID, found); err != nil {
			log.Printf("[ERROR] Failed to join names and addresses of the targets below %s: %v", scopeTargetID, err)
		}
	}
	return found
}

func storeServerIdentity(scopeTargetID, address string, id *serverIdentity) error {
	raw, err := json.Marshal(id)
	if err != nil {
		return err
	}
	host := ""
	if u, err := url.Parse(address); err == nil {
		host = strings.ToLower(u.Hostname())
	}
	mismatched := len(id.CertNames) > 0 && !certificateCovers(id.CertNames, host)
	_, err = dbPool.Exec(context.Background(), `
		INSERT INTO target_urls (scope_target_id, url, identity, ip_address, has_mismatched_ssl, created_at)
		VALUES ($1, $2, $3::jsonb, NULLIF($4, ''), $6, NOW())
		ON CONFLICT (url, scope_target_id) DO UPDATE
		   SET identity = EXCLUDED.identity, ip_address = COALESCE(EXCLUDED.ip_address, target_urls.ip_address),
		       has_mismatched_ssl = CASE WHEN $5 THEN $6 ELSE target_urls.has_mismatched_ssl END, updated_at = NOW()`,
		scopeTargetID, address, string(raw), id.IP, len(id.CertNames) > 0, mismatched)
	return err
}

// askByName makes the tools started from the context ask a hidden server for its name.
func askByName(ctx context.Context, address string, known map[string]*serverIdentity) context.Context {
	if id := known[address]; id != nil && id.ByName != nil {
		return withAskFor(ctx, address, id.ByName.Name)
	}
	return ctx
}

// linkTargetAddresses gives the URL targets that were already made from these servers what is now known:
// the other addresses of the same server, and the name it has to be asked for.
func linkTargetAddresses(ctx context.Context, parentID string, found map[string]*serverIdentity) error {
	byKey := map[string]string{}
	for address, id := range found {
		byKey[normalizeURLMatchKey(address)] = address
		if named, _ := id.testAddress(address); named != address {
			byKey[normalizeURLMatchKey(named)] = address
		}
	}
	rows, err := dbPool.Query(ctx, `SELECT id::text, scope_target FROM scope_targets WHERE type = 'URL' AND parent_id = $1`, parentID)
	if err != nil {
		return err
	}
	targets := map[string]string{}
	for rows.Next() {
		var id, value string
		if err := rows.Scan(&id, &value); err != nil {
			rows.Close()
			return err
		}
		targets[id] = value
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	for targetID, value := range targets {
		address, ok := byKey[normalizeURLMatchKey(value)]
		if !ok {
			continue
		}
		known := targetAddressesOf(address, value, found[address])
		if _, err := dbPool.Exec(ctx, `UPDATE scope_targets SET other_hosts = $2, ask_for_host = $3, sign_in_host = $4 WHERE id = $1`,
			targetID, known.OtherHosts, known.AskFor, known.SignInHost); err != nil {
			return err
		}
		if err := markSignInHost(ctx, dbPool, targetID, known.SignInHost); err != nil {
			return err
		}
	}
	return nil
}

// markSignInHost makes the host a target signs in on one for signing in only. A browser ends up there by
// itself, and a host the user opens is in scope, so without the mark a recording would let the scanners at
// it. What the user already decided or opened stays as it is.
func markSignInHost(ctx context.Context, db interface {
	Exec(context.Context, string, ...any) (pgconn.CommandTag, error)
}, targetID, host string) error {
	if host == "" {
		return nil
	}
	_, err := db.Exec(ctx, `
		INSERT INTO scope_target_scope_hosts (scope_target_id, host, in_scope, auth_host, source, auth_reason)
		SELECT id, $2, FALSE, TRUE, 'metadata', 'the target sends people there to sign in'
		  FROM scope_targets t
		 WHERE id = $1 AND NOT whole_domain
		   AND NOT EXISTS (SELECT 1 FROM manual_crawl_captures c
		                    WHERE c.scope_target_id = t.id AND c.page_opened AND capture_host(c.url) = $2)
		ON CONFLICT (scope_target_id, host) DO NOTHING`, targetID, host)
	return err
}

// targetAddresses is what a URL target knows about its server besides its own value.
type targetAddresses struct {
	OtherHosts []string // more hosts that lead to this server and to no other
	AskFor     string   // the name to ask for, when the server is only reached by address
	SignInHost string   // the other host its page sends the browser to for signing in
}

func targetAddressesOf(found, value string, id *serverIdentity) targetAddresses {
	known := targetAddresses{OtherHosts: []string{}}
	if id == nil {
		return known
	}
	if id.SignsInThere {
		known.SignInHost = id.NextHost
	}
	host := hostFromURL(value)
	foundHost := hostFromURL(found)
	if !isIPLiteralHost(foundHost) {
		return known // several names can share one address, so the address is not this target's own
	}
	named, ask := id.testAddress(found)
	for _, other := range []string{foundHost, hostFromURL(named)} {
		if other != "" && other != host && !slices.Contains(known.OtherHosts, other) {
			known.OtherHosts = append(known.OtherHosts, other)
		}
	}
	if host == foundHost {
		known.AskFor = ask
	}
	return known
}

// loadServerIdentities reads what is known about the found servers of a target, by the key their addresses
// are matched with, without the pages. byAddress leaves out the servers that were found by name.
func loadServerIdentities(ctx context.Context, scopeTargetIDs []string, byAddress bool) (map[string]map[string]foundServer, error) {
	rows, err := dbPool.Query(ctx, `
		SELECT scope_target_id::text, url, identity #- '{by_name,body}' #- '{by_name,headers}' FROM target_urls
		 WHERE scope_target_id = ANY($1::uuid[]) AND identity IS NOT NULL
		   AND (NOT $2 OR url ~ '^https?://(\[|[0-9.]+(:|/|$))')`, scopeTargetIDs, byAddress)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]map[string]foundServer{}
	for rows.Next() {
		var parent, address string
		var raw []byte
		if err := rows.Scan(&parent, &address, &raw); err != nil {
			return nil, err
		}
		id := parseServerIdentity(raw)
		if id == nil {
			continue
		}
		if out[parent] == nil {
			out[parent] = map[string]foundServer{}
		}
		out[parent][normalizeURLMatchKey(address)] = foundServer{address, id}
	}
	return out, rows.Err()
}

type foundServer struct {
	address string
	id      *serverIdentity
}

// keysByName maps the address a server is tested at to the one it was found at, so that a target that was
// made with the name is still known to be that server.
func keysByName(servers map[string]foundServer) map[string]string {
	out := map[string]string{}
	for key, server := range servers {
		if named, _ := server.id.testAddress(server.address); normalizeURLMatchKey(named) != key {
			out[normalizeURLMatchKey(named)] = key
		}
	}
	return out
}

func parseServerIdentity(raw []byte) *serverIdentity {
	if len(raw) == 0 {
		return nil
	}
	var id serverIdentity
	if err := json.Unmarshal(raw, &id); err != nil || id.CheckedAt.IsZero() {
		return nil
	}
	return &id
}
