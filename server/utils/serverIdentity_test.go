package utils

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// certifiedServer is a TLS server whose certificate is made for names.
func certifiedServer(t *testing.T, handler http.HandlerFunc, names ...string) *httptest.Server {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cert := &x509.Certificate{SerialNumber: big.NewInt(1), NotAfter: time.Now().Add(time.Hour)}
	if len(names) > 0 {
		cert.Subject, cert.DNSNames = pkix.Name{CommonName: names[0]}, names
	}
	raw, err := x509.CreateCertificate(rand.Reader, cert, cert, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(handler)
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{raw}, PrivateKey: key}}}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv
}

// useNames makes DNS answer from the two maps.
func useNames(t *testing.T, addresses map[string][]string, reverse map[string][]string) {
	t.Helper()
	oldAddresses, oldNames := lookupAddresses, lookupNames
	t.Cleanup(func() { lookupAddresses, lookupNames = oldAddresses, oldNames })
	answer := func(from map[string][]string) func(context.Context, string) ([]string, error) {
		return func(_ context.Context, asked string) ([]string, error) {
			if found, ok := from[asked]; ok {
				return found, nil
			}
			return nil, errors.New("no such host")
		}
	}
	lookupAddresses, lookupNames = answer(addresses), answer(reverse)
}

func askedFor(r *http.Request) string {
	host, _, _ := strings.Cut(r.Host, ":")
	return host
}

const testSignInPage = `<title>Northwind portal</title><form method="post"><input name="user"><input type="password" name="pw"></form>`

func TestAServerThatHidesBehindItsNameIsFound(t *testing.T) {
	srv := certifiedServer(t, func(w http.ResponseWriter, r *http.Request) {
		if askedFor(r) != "vpn.northwind.example" {
			http.NotFound(w, r)
			return
		}
		if r.URL.Path == "/" {
			_, _ = w.Write([]byte(`<script>document.location.href="/+CSCOE+/logon.html?tgroup=x"</script>`))
			return
		}
		_, _ = w.Write([]byte(testSignInPage))
	}, "vpn.northwind.example")
	useNames(t, map[string][]string{"vpn.northwind.example": {"203.0.113.99"}},
		map[string][]string{"127.0.0.1": {"host-127-0-0-1.isp.example."}})

	id, err := identifyServer(context.Background(), srv.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	if id.ByName == nil || id.ByName.Name != "vpn.northwind.example" || id.ByName.Status != 200 || id.ByName.Title != "Northwind portal" {
		t.Fatalf("the page behind the name was not found: %+v", id.ByName)
	}
	if !id.SignIn || id.Gateway != "Cisco VPN" {
		t.Errorf("sign-in %v, gateway %q", id.SignIn, id.Gateway)
	}
	if address, ask := id.testAddress(srv.URL); address != srv.URL || ask != "vpn.northwind.example" {
		t.Errorf("a name that leads to another server is tested at %s asking for %q", address, ask)
	}
	if len(id.Names) != 1 {
		t.Errorf("a reverse name that only spells out the address was kept: %+v", id.Names)
	}
	var clues []string
	for _, c := range serverClues(ROITargetInput{URL: srv.URL, Identity: id, HasMismatchedSSL: true}.seenByName()) {
		clues = append(clues, c.ID)
	}
	if want := []string{"hidden", "login", "gateway", "mismatch", "away"}; !slices.Equal(clues, want) {
		t.Errorf("clues %v, want %v", clues, want)
	}
}

func TestAServerIsTestedByTheNameThatLeadsToIt(t *testing.T) {
	page := func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(testSignInPage)) }
	for name, c := range map[string]struct {
		handler   http.HandlerFunc
		certNames []string
		addresses map[string][]string
		reverse   map[string][]string
		want      string // "" stays at the address
	}{
		"certificate name leads here": {page, []string{"portal.northwind.example"},
			map[string][]string{"portal.northwind.example": {"127.0.0.1"}}, nil, "portal.northwind.example"},
		"certificate name leads here and elsewhere": {page, []string{"portal.northwind.example"},
			map[string][]string{"portal.northwind.example": {"127.0.0.1", "203.0.113.9"}}, nil, ""},
		"reverse name leads back": {page, nil, map[string][]string{"mail.northwind.example": {"127.0.0.1"}},
			map[string][]string{"127.0.0.1": {"mail.northwind.example."}}, "mail.northwind.example"},
		"reverse name does not lead back": {page, nil, nil,
			map[string][]string{"127.0.0.1": {"mail.northwind.example."}}, ""},
		"the page tells the name": {func(w http.ResponseWriter, r *http.Request) {
			if askedFor(r) != "shop.northwind.example" {
				http.Redirect(w, r, "https://shop.northwind.example/login", http.StatusFound)
				return
			}
			page(w, r)
		}, nil, map[string][]string{"shop.northwind.example": {"127.0.0.1"}}, nil, "shop.northwind.example"},
		"an address as a certificate name": {page, []string{"127.0.0.1"},
			map[string][]string{"127.0.0.1": {"127.0.0.1"}}, nil, ""},
	} {
		srv := certifiedServer(t, c.handler, c.certNames...)
		useNames(t, c.addresses, c.reverse)
		id, err := identifyServer(context.Background(), srv.URL, nil)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		u, _ := url.Parse(srv.URL)
		want := srv.URL
		if c.want != "" {
			want = "https://" + c.want + ":" + u.Port()
		}
		if address, ask := id.testAddress(srv.URL); address != want || ask != "" {
			t.Errorf("%s: tested at %s asking for %q, want %s", name, address, ask, want)
		}
		if id.NextHost != "" || !id.SignIn {
			t.Errorf("%s: next host %q, sign-in %v", name, id.NextHost, id.SignIn)
		}
	}
}

func TestIdentifyingAServerNeverLeavesIt(t *testing.T) {
	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Error("another server got a request")
	}))
	t.Cleanup(other.Close)
	useNames(t, map[string][]string{"login.northwind.example": {"203.0.113.7"}}, nil)
	otherPort := other.URL + "/admin"
	for name, answer := range map[string]http.HandlerFunc{
		"redirect": func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "https://login.northwind.example/idp/SSO", 302)
		},
		"form that sends itself": func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte(`<body onload="document.forms[0].submit()"><form method="POST" action="https://login.northwind.example/idp/SSO"></form>`))
		},
		"meta refresh": func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte(`<meta http-equiv="refresh" content="0;url=https://login.northwind.example/saml">`))
		},
		"another port": func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, otherPort, 302) },
	} {
		srv := certifiedServer(t, answer)
		id, err := identifyServer(context.Background(), srv.URL, nil)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if name == "another port" {
			continue
		}
		if id.NextHost != "login.northwind.example" || !id.SignsInThere || !id.SignIn {
			t.Errorf("%s: next host %q, signs in there %v, sign-in %v", name, id.NextHost, id.SignsInThere, id.SignIn)
		}
	}
}

// Whoever runs a server decides what its certificate says, and a name from it is handed to tools.
func TestOnlyRealNamesAreTakenFromACertificate(t *testing.T) {
	srv := certifiedServer(t, http.NotFound, "good.northwind.example", "*.northwind.example")
	conn, err := tls.Dial("tcp", strings.TrimPrefix(srv.URL, "https://"), &tls.Config{InsecureSkipVerify: true})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	state := conn.ConnectionState()
	if got := certificateNames(&state); !slices.Equal(got, []string{"good.northwind.example", "*.northwind.example"}) {
		t.Errorf("names %v", got)
	}
	bad := *state.PeerCertificates[0]
	bad.Subject.CommonName = "Northwind Default Certificate"
	bad.DNSNames = []string{"a.example,MAP * 203.0.113.1", "-v.example/..", "x.example\r\nCookie: a", "203.0.113.4", "localhost"}
	state.PeerCertificates = []*x509.Certificate{&bad}
	if got := certificateNames(&state); len(got) != 0 {
		t.Errorf("kept %q", got)
	}
}

// A large company puts a hundred names on one certificate, and the site can be the last of them.
func TestACertificateWithManyNamesCoversItsLastOne(t *testing.T) {
	names := []string{"san2.northwind.example"}
	for i := range 93 {
		names = append(names, fmt.Sprintf("a%02d.northwind.example", i))
	}
	names = append(names, "www.northwind.example")
	srv := certifiedServer(t, http.NotFound, names...)
	conn, err := tls.Dial("tcp", strings.TrimPrefix(srv.URL, "https://"), &tls.Config{InsecureSkipVerify: true})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	state := conn.ConnectionState()
	got := certificateNames(&state)
	if !slices.Equal(got, names) {
		t.Errorf("%d names, want all %d", len(got), len(names))
	}
	for host, mismatched := range map[string]bool{"www.northwind.example": false, "ugc.northwind.example": true} {
		if info, _ := sslAndVisitCertFromLeaf(host, state.PeerCertificates[0], got); info.IsMismatched != mismatched {
			t.Errorf("%s mismatched = %v, want %v", host, info.IsMismatched, mismatched)
		}
	}

	// A server found by its address still looks up only a few of them.
	useNames(t, nil, nil)
	id, err := identifyServer(context.Background(), srv.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(id.CertNames) != len(names) || len(id.Names) != identityNamesKept {
		t.Errorf("kept %d certificate names and looked up %d, want %d and %d", len(id.CertNames), len(id.Names), len(names), identityNamesKept)
	}
}

func TestADeniedNameIsNotAskedFor(t *testing.T) {
	var mu sync.Mutex
	asked := map[string]bool{}
	srv := certifiedServer(t, func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		asked[askedFor(r)] = true
		http.NotFound(w, r)
	}, "health.northwind.example", "vpn.northwind.example")
	useNames(t, nil, nil)
	scope := newScanScope("127.0.0.1", nil, scopeRulesFor(t, "!health.northwind.example"))
	if _, err := identifyServer(context.Background(), srv.URL, scope); err != nil {
		t.Fatal(err)
	}
	if asked["health.northwind.example"] || !asked["vpn.northwind.example"] {
		t.Errorf("asked for %v", asked)
	}
}

func TestCluesAreCountedOnce(t *testing.T) {
	signIn := ROITargetInput{URL: "https://203.0.113.27", StatusCode: 200, HTTPResponse: testSignInPage, HasMismatchedSSL: true}
	plain, clues := scoreWithClues(signIn)
	for _, c := range clues {
		if !c.Counted {
			t.Errorf("%s is part of the score rules and must not add points again", c.ID)
		}
	}

	hidden := ROITargetInput{URL: signIn.URL, StatusCode: 404, HTTPResponse: "not found", HasMismatchedSSL: true, Identity: &serverIdentity{
		IP: "203.0.113.27", CertNames: []string{"vpn.northwind.example"}, SignIn: true,
		ByName: &namedPage{Name: "vpn.northwind.example", Status: 200, Body: testSignInPage}}}
	if got := CalculateROIScore(hidden); got != plain+25 {
		t.Errorf("a hidden server scores %d, want the %d of its page and 25 for being hidden", got, plain)
	}

	// The page of a gateway is a sign-in and little else, which is what the penalty for a sign-in wall is about.
	wall := ROITargetInput{URL: "https://203.0.113.26", StatusCode: 200, HTTPResponse: "<title>Sign in</title> okta-signin-widget", Title: "Okta"}
	before := CalculateROIScore(wall)
	wall.Identity = &serverIdentity{Gateway: "NetScaler", SignIn: true}
	if after := CalculateROIScore(wall); after < before+40 {
		t.Errorf("the sign-in of a gateway scores %d, without the clues %d", after, before)
	}
}
