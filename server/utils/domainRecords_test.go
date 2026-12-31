package utils

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

func TestRDAPRecordsLookupScenarios(t *testing.T) {
	prevBootstrap := ianaRDAPBootstrapURL
	prevRetry := rdapRetryWait
	prevAllowed := rdapTestAllowedHosts
	prevTransport := rdapTestTransport
	prevNS := lookupDomainNS
	t.Cleanup(func() {
		ianaRDAPBootstrapURL = prevBootstrap
		rdapRetryWait = prevRetry
		rdapTestAllowedHosts = prevAllowed
		rdapTestTransport = prevTransport
		lookupDomainNS = prevNS
		resetRDAPBootstrapCache()
	})
	rdapRetryWait = 5 * time.Millisecond
	resetRDAPBootstrapCache()

	lookupDomainNS = func(_ context.Context, domain string) ([]*net.NS, error) {
		return []*net.NS{{Host: "ns2.dns.example."}, {Host: "ns1.dns.example."}}, nil
	}

	// A separate private server that must NEVER be contacted when a registry hands back a link to it.
	var privateHits atomic.Int32
	privateSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		privateHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer privateSrv.Close()

	// Legitimate registrar server (allowed in test host allowlist).
	var registrarSawCookieOrCustom atomic.Int32
	registrarSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Cookie") != "" || r.Header.Get("X-Target-Test") != "" {
			registrarSawCookieOrCustom.Add(1)
		}
		w.Header().Set("Content-Type", "application/rdap+json")
		switch r.URL.Path {
		case "/domain/from-registrar.example":
			_, _ = io.WriteString(w, `{
				"entities": [{
					"roles": ["registrant"],
					"vcardArray": ["vcard", [["version", {}, "text", "4.0"], ["org", {}, "text", "NWT Holdings, Inc."]]]
				}]
			}`)
		case "/domain/privacy-registrar.example":
			_, _ = io.WriteString(w, `{
				"entities": [{
					"roles": ["registrant"],
					"vcardArray": ["vcard", [["version", {}, "text", "4.0"], ["fn", {}, "text", "Domains By Proxy, LLC"]]]
				}]
			}`)
		case "/domain/redirect-private.example":
			http.Redirect(w, r, privateSrv.URL+"/secret", http.StatusFound)
		default:
			http.NotFound(w, r)
		}
	}))
	defer registrarSrv.Close()

	var attempts429 atomic.Int32
	var registrySawCookieOrCustom atomic.Int32
	registrySrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Cookie") != "" || r.Header.Get("X-Target-Test") != "" {
			registrySawCookieOrCustom.Add(1)
		}
		w.Header().Set("Content-Type", "application/rdap+json")
		switch r.URL.Path {
		case "/domain/from-registrar.example":
			_, _ = fmt.Fprintf(w, `{
				"events": [{"eventAction": "registration", "eventDate": "2004-05-01T00:00:00Z"}],
				"entities": [{"roles": ["registrar"], "vcardArray": ["vcard", [["fn", {}, "text", "Example Registrar"]]]}],
				"links": [{"rel": "related", "href": %q, "type": "application/rdap+json"}]
			}`, registrarSrv.URL+"/domain/from-registrar.example")
		case "/domain/privacy-registrar.example":
			_, _ = fmt.Fprintf(w, `{
				"events": [{"eventAction": "registration", "eventDate": "2020-01-02T00:00:00Z"}],
				"links": [{"rel": "related", "href": %q, "type": "application/rdap+json"}]
			}`, registrarSrv.URL+"/domain/privacy-registrar.example")
		case "/domain/unregistered.example":
			http.NotFound(w, r)
		case "/domain/retry-429.example":
			if attempts429.Add(1) == 1 {
				w.Header().Set("Retry-After", "1")
				w.WriteHeader(http.StatusTooManyRequests)
				return
			}
			_, _ = io.WriteString(w, `{
				"events": [{"eventAction": "registration", "eventDate": "2019-09-10T00:00:00Z"}],
				"entities": [{"roles": ["registrant"], "vcardArray": ["vcard", [["org", {}, "text", "Northwind Traders Co., Inc."]]]}]
			}`)
		case "/domain/huge.example":
			_, _ = io.WriteString(w, `{"pad":"`+strings.Repeat("a", rdapMaxBodyBytes+1024)+`"}`)
		case "/domain/broken.example":
			_, _ = io.WriteString(w, `{not valid json`)
		case "/domain/private-link.example":
			// Points to privateSrv which is NOT in rdapTestAllowedHosts -> must be blocked!
			_, _ = fmt.Fprintf(w, `{
				"events": [{"eventAction": "registration", "eventDate": "2021-03-04T00:00:00Z"}],
				"links": [{"rel": "related", "href": %q, "type": "application/rdap+json"}]
			}`, privateSrv.URL+"/domain/private-link.example")
		case "/domain/private-redirect.example":
			_, _ = fmt.Fprintf(w, `{
				"events": [{"eventAction": "registration", "eventDate": "2021-03-04T00:00:00Z"}],
				"links": [{"rel": "related", "href": %q, "type": "application/rdap+json"}]
			}`, registrarSrv.URL+"/domain/redirect-private.example")
		case "/domain/http-link.example":
			_, _ = io.WriteString(w, `{
				"events": [{"eventAction": "registration", "eventDate": "2021-03-04T00:00:00Z"}],
				"links": [{"rel": "related", "href": "http://registrar.example/domain/http-link.example", "type": "application/rdap+json"}]
			}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer registrySrv.Close()

	// Bootstrap server returning registrySrv for "example" and a longer match for "co.example".
	bootstrapSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprintf(w, `{"services":[[["example"],[%q]],[["co.example"],[%q]]]}`, registrySrv.URL, registrySrv.URL+"/co")
	}))
	defer bootstrapSrv.Close()

	regU, _ := url.Parse(registrySrv.URL)
	rarU, _ := url.Parse(registrarSrv.URL)
	ianaRDAPBootstrapURL = bootstrapSrv.URL + "/dns.json"
	rdapTestAllowedHosts = map[string]bool{
		regU.Host: true,
		rarU.Host: true,
	}
	rdapTestTransport = &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}

	services, err := getRDAPBootstrap(t.Context())
	if err != nil {
		t.Fatalf("getRDAPBootstrap: %v", err)
	}
	if got := rdapServiceURLForDomain(services, "shop.co.example"); got != registrySrv.URL+"/co" {
		t.Errorf("longest ending match = %q, want %q", got, registrySrv.URL+"/co")
	}

	client := rdapHTTPClient()
	limiter := newRDAPHostLimiter()

	// 1. Registry without owner -> follows registrar link and gets owner.
	rec, _ := lookupDomainRecord(t.Context(), client, limiter, services, "from-registrar.example")
	if rec.State != "registered" || rec.Owner != "NWT Holdings, Inc." || rec.OwnerHidden || rec.Registrar != "Example Registrar" || rec.Since != "2004-05-01" {
		t.Errorf("from-registrar = %+v", rec)
	}
	if len(rec.NameServers) != 2 || rec.NameServers[0] != "ns1.dns.example" {
		t.Errorf("name servers = %+v", rec.NameServers)
	}

	// 2. Hidden owner words become owner_hidden=true, owner="".
	rec, _ = lookupDomainRecord(t.Context(), client, limiter, services, "privacy-registrar.example")
	if rec.State != "registered" || rec.Owner != "" || !rec.OwnerHidden {
		t.Errorf("privacy-registrar = %+v", rec)
	}

	// 3. 404 -> not_registered.
	rec, _ = lookupDomainRecord(t.Context(), client, limiter, services, "unregistered.example")
	if rec.State != "not_registered" {
		t.Errorf("unregistered = %+v, want not_registered", rec)
	}

	// 4. 429: not asked again at once, but later and with success.
	busy := newRDAPHostLimiter()
	rec, pending := lookupDomainRecord(t.Context(), client, busy, services, "retry-429.example")
	if rec.State != "unknown" || pending == nil || attempts429.Load() != 1 {
		t.Fatalf("retry-429 = %+v pending=%+v (attempts=%d), want one refused lookup", rec, pending, attempts429.Load())
	}
	late := rdapLateReader{client: client, limiter: busy, services: services, pending: []rdapPending{*pending}}
	rec = late.read(t.Context(), map[string]InvestigateRecords{"retry-429.example": rec}, nil)["retry-429.example"]
	if rec.State != "registered" || rec.Owner != "Northwind Traders Co., Inc." || attempts429.Load() != 2 {
		t.Errorf("retry-429 = %+v (attempts=%d)", rec, attempts429.Load())
	}

	// 5. Huge answer (> 1 MB) -> unknown.
	rec, _ = lookupDomainRecord(t.Context(), client, limiter, services, "huge.example")
	if rec.State != "unknown" {
		t.Errorf("huge = %+v, want unknown", rec)
	}

	// 6. Broken JSON -> unknown.
	rec, _ = lookupDomainRecord(t.Context(), client, limiter, services, "broken.example")
	if rec.State != "unknown" {
		t.Errorf("broken = %+v, want unknown", rec)
	}

	// 7. Link to private address, redirect to private address, and plain HTTP link must NEVER hit privateSrv.
	for _, dom := range []string{"private-link.example", "private-redirect.example", "http-link.example"} {
		rec, _ = lookupDomainRecord(t.Context(), client, limiter, services, dom)
		if rec.State != "registered" || rec.Owner != "" {
			t.Errorf("%s = %+v, want registered without owner", dom, rec)
		}
	}
	if privateHits.Load() != 0 {
		t.Fatalf("private server was contacted %d time(s); want 0", privateHits.Load())
	}
	if registrySawCookieOrCustom.Load() != 0 || registrarSawCookieOrCustom.Load() != 0 {
		t.Fatalf("registry/registrar received target headers or cookies")
	}
}

func TestVisitDomainScenariosAndConcurrency(t *testing.T) {
	prevTransport := investigateVisitTransportOverride
	t.Cleanup(func() { investigateVisitTransportOverride = prevTransport })

	// Target server serving ok, huge page, www redirect, cross-domain redirect, icon, sign-in.
	var otherServerHits atomic.Int32
	otherSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		otherServerHits.Add(1)
		_, _ = io.WriteString(w, "<html><title>Other</title></html>")
	}))
	defer otherSrv.Close()

	var cutOffListener net.Listener
	cutOffListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer cutOffListener.Close()
	go func() {
		for {
			conn, err := cutOffListener.Accept()
			if err != nil {
				return
			}
			_ = conn.Close()
		}
	}()

	var okHits atomic.Int32
	var inFlight, maxInFlight atomic.Int32
	mainSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host := strings.ToLower(r.Host)
		switch {
		case strings.HasPrefix(host, "slow-"):
			cur := inFlight.Add(1)
			for {
				prev := maxInFlight.Load()
				if cur <= prev || maxInFlight.CompareAndSwap(prev, cur) {
					break
				}
			}
			time.Sleep(35 * time.Millisecond)
			inFlight.Add(-1)
			_, _ = io.WriteString(w, "<html><title>Slow</title><body>"+strings.Repeat("word ", 60)+"</body></html>")
		case host == "redirect-www.example":
			http.Redirect(w, r, "https://www.redirect-www.example/home", http.StatusMovedPermanently)
		case host == "www.redirect-www.example":
			if r.URL.Path == "/favicon.ico" {
				w.Header().Set("Content-Type", "image/x-icon")
				_, _ = w.Write([]byte("ICONBYTES"))
				return
			}
			_, _ = io.WriteString(w, `<html><head><TITLE data-x="1">Northwind &amp; Co.</TITLE></head><body><form><input type="password" name="pw"></form><script>gtag('config','G-ABC12345');</script><footer>Copyright 2019 Northwind `+strings.Repeat("content ", 40)+`</footer></body></html>`)
		case host == "redirect-other.example":
			http.Redirect(w, r, "https://other.example/welcome", http.StatusMovedPermanently)
		case host == "huge-page.example":
			w.Header().Set("Content-Type", "text/html")
			_, _ = io.WriteString(w, "<html><title>Big</title><body>"+strings.Repeat("A", investigatePageMaxBytes+64*1024)+"</body></html>")
		case host == "out-of-scope.example":
			okHits.Add(1)
			_, _ = io.WriteString(w, "<html><title>Should not be reached</title></html>")
		default:
			http.NotFound(w, r)
		}
	}))
	defer mainSrv.Close()

	dialer := &net.Dialer{Timeout: 2 * time.Second}
	investigateVisitTransportOverride = func() http.RoundTripper {
		return &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				host, _, _ := net.SplitHostPort(addr)
				switch strings.ToLower(host) {
				case "no-address.example":
					return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
				case "timeout.example":
					return nil, context.DeadlineExceeded
				case "refused.example":
					return nil, &net.OpError{Op: "dial", Net: "tcp", Err: syscall.ECONNREFUSED}
				case "cutoff.example":
					return dialer.DialContext(ctx, network, cutOffListener.Addr().String())
				case "failed.example":
					return nil, errors.New("unexpected protocol failure")
				case "other.example":
					return dialer.DialContext(ctx, network, otherSrv.Listener.Addr().String())
				default:
					return dialer.DialContext(ctx, network, mainSrv.Listener.Addr().String())
				}
			},
		}
	}

	// 1. Every visit.answer error code.
	for dom, want := range map[string]string{
		"no-address.example": "no_address",
		"timeout.example":    "no_answer",
		"refused.example":    "refused",
		"cutoff.example":     "cut_off",
		"failed.example":     "failed",
	} {
		_, _, _, v := visitDomain(t.Context(), nil, dom, "Northwind")
		if v == nil || v.Answer != want {
			t.Errorf("visitDomain(%s): got %+v, want answer=%q", dom, v, want)
		}
	}

	// 2. Out-of-scope domain -> left_out and ZERO requests.
	denyScope := &ScanScope{
		open:    true,
		domains: map[string]bool{},
		extra:   map[string]bool{},
		refused: map[string]int{},
		rules:   []ScopeRule{{ID: "deny-1", Enabled: true, Effect: EffectDeny, Kind: KindHost, Value: "out-of-scope.example"}},
	}
	_, _, _, v := visitDomain(t.Context(), denyScope, "out-of-scope.example", "Northwind")
	if v == nil || v.Answer != "left_out" {
		t.Errorf("out-of-scope visit = %+v, want left_out", v)
	}
	if okHits.Load() != 0 {
		t.Fatalf("out-of-scope server received %d request(s), want 0", okHits.Load())
	}

	// 3. Redirect to www (same root domain) -> followed, extracts title, entities, sign-in, tracking, copyright, icon.
	sslInfo, httpInfo, _, v := visitDomain(t.Context(), nil, "redirect-www.example", "Northwind")
	if v == nil || v.Answer != "ok" || v.GoesTo != "" {
		t.Fatalf("redirect-www visit = %+v", v)
	}
	if httpInfo == nil || httpInfo.StatusCode != 200 || httpInfo.Title != "Northwind & Co." {
		t.Errorf("redirect-www http = %+v", httpInfo)
	}
	if sslInfo == nil || v.Certificate == nil {
		t.Errorf("expected sslInfo and visit.certificate on HTTPS visit")
	}
	if !v.SignIn || v.CopyrightYear != 2019 || len(v.Tracking) != 1 || v.Tracking[0] != "G-ABC12345" || v.Icon == "" || v.Empty {
		t.Errorf("redirect-www parsed facts = %+v", v)
	}

	// 4. Redirect to another domain -> recorded in goes_to, and otherSrv MUST see ZERO requests.
	_, httpInfo, _, v = visitDomain(t.Context(), nil, "redirect-other.example", "Northwind")
	if v == nil || v.Answer != "ok" || v.GoesTo != "other.example" || httpInfo == nil || httpInfo.StatusCode != 301 {
		t.Errorf("redirect-other = http=%+v visit=%+v", httpInfo, v)
	}
	if otherServerHits.Load() != 0 {
		t.Fatalf("other domain server received %d request(s), want 0", otherServerHits.Load())
	}

	// 5. Huge page capped at 512 KB without error.
	_, httpInfo, _, v = visitDomain(t.Context(), nil, "huge-page.example", "Northwind")
	if v == nil || v.Answer != "ok" || httpInfo == nil || httpInfo.Title != "Big" || v.Empty {
		t.Errorf("huge-page = http=%+v visit=%+v", httpInfo, v)
	}

	// 6. Never more than 10 concurrent visits.
	slowDomains := make([]string, 25)
	for i := range slowDomains {
		slowDomains[i] = fmt.Sprintf("slow-%d.example", i)
	}
	eachAtOnce(t.Context(), slowDomains, investigateVisitWorkers, func(d string) {
		visitDomain(t.Context(), nil, d, "Northwind")
	})
	if maxInFlight.Load() > investigateVisitWorkers {
		t.Fatalf("max concurrent visits = %d, exceeds limit %d", maxInFlight.Load(), investigateVisitWorkers)
	}
	if maxInFlight.Load() < 2 {
		t.Errorf("expected parallel visits up to 10, observed max %d", maxInFlight.Load())
	}
}

func TestCTLCertificatesAndShodanFoundExtraction(t *testing.T) {
	// CTL certificates grouped by root domain of common_name.
	certs := ctlCompanyCertificates([]ctlCompanyNames{
		{CommonName: "*.northwind.example", NameValue: "Northwind Traders Co., Inc.", NotBefore: "2011-08-03T00:00:00"},
		{CommonName: "api.northwind.example", NameValue: "Northwind Traders Co., Inc.", NotBefore: "2026-08-17T12:00:00"},
		{CommonName: "shop.partfinder.co.uk", NameValue: "PartFinder Ltd.", NotBefore: "2024-02-01"},
	})
	nw := certs["northwind.example"]
	if len(nw) != 1 || nw[0].Org != "Northwind Traders Co., Inc." || nw[0].First != "2011-08-03" || nw[0].Last != "2026-08-17" || nw[0].Count != 2 {
		t.Fatalf("unexpected northwind certs: %+v", nw)
	}
	if len(certs["partfinder.co.uk"]) != 1 {
		t.Fatalf("expected public-suffix-aware root partfinder.co.uk, got %+v", certs)
	}

	// Shodan found reasons: certificate, network, title, words (<=200 chars), provider (hostnames only).
	prevBase := shodanAPIBase
	t.Cleanup(func() { shodanAPIBase = prevBase })

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("query")
		switch {
		case strings.HasPrefix(q, "ssl.cert.subject.O:"):
			_, _ = io.WriteString(w, `{"total":1,"matches":[{"ssl":{"cert":{"subject":{"O":"Northwind Traders Co., Inc.","CN":"nwtstatic.example"}}},"hostnames":["host-17.fibernet.example"]}]}`)
		case strings.HasPrefix(q, "org:"):
			_, _ = io.WriteString(w, `{"total":1,"matches":[{"ip_str":"198.51.100.5","org":"Northwind Traders Co.","http":{"host":"supplierportal.example"}}]}`)
		case strings.HasPrefix(q, "http.title:"):
			_, _ = io.WriteString(w, `{"total":1,"matches":[{"http":{"host":"northwindcabinets.example","title":"Northwind Cabinets, kitchens and baths"}}]}`)
		case strings.HasPrefix(q, "http.html:"):
			longHTML := "<html><body>" + strings.Repeat("filler ", 40) + "Welcome to Northwind baby fair, 28 to 31 May " + strings.Repeat("more ", 40) + "</body></html>"
			_, _ = fmt.Fprintf(w, `{"total":1,"matches":[{"http":{"host":"northwind-fair.example","html":%q}}]}`, longHTML)
		default:
			_, _ = io.WriteString(w, `{"total":0,"matches":[]}`)
		}
	}))
	defer srv.Close()
	shodanAPIBase = srv.URL

	plan := shodanCompanyPlanFor("Northwind", map[string]any{"perQueryDelaySeconds": 0.0})
	domains, reasons, _, err := searchShodanForCompanyWithReasons(t.Context(), "Northwind", "key", plan)
	if err != nil {
		t.Fatalf("searchShodanForCompanyWithReasons: %v", err)
	}
	if len(domains) != 5 {
		t.Fatalf("expected 5 domains, got %v", domains)
	}
	checkReason := func(dom, wantHow, wantSub string) {
		t.Helper()
		list := reasons[dom]
		if len(list) == 0 || list[0].How != wantHow || !strings.Contains(list[0].Matched, wantSub) {
			t.Errorf("%s reason = %+v, want how=%q containing %q", dom, list, wantHow, wantSub)
		}
		if len([]rune(list[0].Matched)) > 200 {
			t.Errorf("%s matched length %d > 200", dom, len([]rune(list[0].Matched)))
		}
	}
	checkReason("nwtstatic.example", "certificate", "Northwind Traders Co., Inc.")
	checkReason("fibernet.example", "provider", "host-17.fibernet.example")
	checkReason("supplierportal.example", "network", "198.51.100.5, Northwind Traders Co.")
	checkReason("northwindcabinets.example", "title", "Northwind Cabinets")
	checkReason("northwind-fair.example", "words", "Northwind baby fair")
}

// A registrar that answers two lookups per second-long window must get no request inside a pause, and
// must not hold up another registrar.
func TestARegistrarThatLimitsUsIsAskedAtItsOwnPace(t *testing.T) {
	prevRetry, prevAllowed, prevTransport, prevNS, prevMost := rdapRetryWait, rdapTestAllowedHosts, rdapTestTransport, lookupDomainNS, rdapWaitAtMost
	t.Cleanup(func() {
		rdapRetryWait, rdapTestAllowedHosts, rdapTestTransport, lookupDomainNS, rdapWaitAtMost = prevRetry, prevAllowed, prevTransport, prevNS, prevMost
	})
	rdapRetryWait = 20 * time.Millisecond
	lookupDomainNS = func(context.Context, string) ([]*net.NS, error) { return nil, errors.New("no name servers") }

	var mu sync.Mutex
	var windowStart time.Time
	inWindow, refused, asked := 0, 0, 0
	owner := `{"entities":[{"roles":["registrant"],"vcardArray":["vcard",[["org",{},"text","NWT Holdings, Inc."]]]}]}`
	slow := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		asked++
		if time.Since(windowStart) >= time.Second {
			windowStart, inWindow = time.Now(), 0
		}
		if inWindow++; inWindow > 2 {
			refused++
			w.Header().Set("Retry-After", "1")
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		_, _ = io.WriteString(w, owner)
	}))
	defer slow.Close()
	quick := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, owner) }))
	defer quick.Close()
	hostOf := func(raw string) string {
		u, err := url.Parse(raw)
		if err != nil {
			t.Fatal(err)
		}
		return u.Host
	}
	rdapTestAllowedHosts = map[string]bool{hostOf(slow.URL): true, hostOf(quick.URL): true}
	rdapTestTransport = &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}

	newReader := func() (*rdapLateReader, map[string]InvestigateRecords) {
		late := &rdapLateReader{client: rdapHTTPClient(), limiter: newRDAPHostLimiter()}
		known := map[string]InvestigateRecords{}
		for i := range 5 {
			d := fmt.Sprintf("slow-%d.example", i)
			late.pending = append(late.pending, rdapPending{domain: d, url: slow.URL + "/domain/" + d, registrar: true})
			known[d] = InvestigateRecords{State: "registered", Since: "2015-01-01", OwnerUnread: true}
		}
		late.pending = append(late.pending, rdapPending{domain: "quick.example", url: quick.URL + "/domain/quick.example", registrar: true})
		known["quick.example"] = InvestigateRecords{State: "registered", Since: "2015-01-01", OwnerUnread: true}
		return late, known
	}

	late, known := newReader()
	var steps []int
	got := late.read(t.Context(), known, func(done, total int) {
		if total != 6 {
			t.Errorf("total = %d, want 6", total)
		}
		steps = append(steps, done)
	})
	for d := range known {
		if rec := got[d]; rec.Owner != "NWT Holdings, Inc." || rec.OwnerUnread || rec.Since != "2015-01-01" {
			t.Errorf("%s = %+v, want the owner next to the date that was known", d, rec)
		}
	}
	if fmt.Sprint(steps) != "[1 2 3 4 5 6]" {
		t.Errorf("progress = %v", steps)
	}
	if refused > 2 || asked > 7 {
		t.Errorf("%d of %d requests were refused, want at most one per pause", refused, asked)
	}

	// Out of time: what was read stays, the rest is still marked as not read.
	rdapWaitAtMost = 300 * time.Millisecond
	late, known = newReader()
	mu.Lock()
	windowStart, inWindow = time.Now(), 2
	mu.Unlock()
	start := time.Now()
	got = late.read(t.Context(), known, nil)
	if len(got) != 1 || got["quick.example"].Owner == "" {
		t.Errorf("out of time = %+v, want only the quick registrar's domain", got)
	}
	if took := time.Since(start); took > 900*time.Millisecond {
		t.Errorf("reading ended after %s, want the limit of 300ms", took)
	}
}

func TestRDAPServiceOfCountsATucowsRegistrarWithTheOthers(t *testing.T) {
	for host, want := range map[string]string{
		"enom.rdap.tucows.com": "tucows.com", "opensrs.rdap.tucows.com:443": "tucows.com",
		"rdap.godaddy.com": "godaddy.com", "127.0.0.1:8443": "127.0.0.1:8443", "tucows.com": "tucows.com",
	} {
		if got := rdapServiceOf(host); got != want {
			t.Errorf("rdapServiceOf(%q) = %q, want %q", host, got, want)
		}
	}
}
