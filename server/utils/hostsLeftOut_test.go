package utils

import (
	"context"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"testing"
)

const howToAllowHost = "If your program covers it, allow the host in the results of Manual crawling, under Hosts."

func TestWhatARunLeftOutIsOneShortLine(t *testing.T) {
	scope := newScanScope("app.example.test", []string{"shop.example.test"}, scopeRulesFor(t, "!off.example.test"))
	left := func(addresses ...string) hostsLeftOut {
		h := hostsLeftOut{}
		for _, a := range addresses {
			h.add(scope, a)
		}
		return h
	}
	for _, test := range []struct {
		left             hostsLeftOut
		what, done, want string
	}{
		// Hosts in scope, and the ones somebody already decided about, need no decision.
		{left("https://app.example.test/a", "https://shop.example.test/", "https://off.example.test/", "not an address"), "script", "left out", ""},
		{left("https://cdn.example.test/a.js"), "script", "left out",
			"1 script was left out because its host is not in scope: cdn.example.test. " + howToAllowHost},
		{left("https://cdn.example.test/a.js", "https://cdn.example.test/b.js"), "script", "left out",
			"2 scripts were left out because their host is not in scope: cdn.example.test. " + howToAllowHost},
		{left("https://cdn.test/1", "https://cdn.test/2", "https://cdn.test/3", "https://api.example.test/", "https://b.test/", "https://c.test/"),
			"link", "not followed", "6 links were not followed because their hosts are not in scope: " +
				"api.example.test, cdn.test (3), b.test and 1 more. " + howToAllowHost},
		{left("https://api.example.test/"), "chosen host", "queried",
			"1 chosen host was not queried because it is not in scope: api.example.test. " + howToAllowHost},
	} {
		done := test.done
		if test.what == "chosen host" {
			done = "not " + done
		}
		if got := test.left.sentence(scope, test.what, done); got != test.want {
			t.Errorf("got  %q\nwant %q", got, test.want)
		}
	}

	narrowed := newScanScope("app.example.test", nil, scopeRulesFor(t, "app.example.test"))
	h := hostsLeftOut{}
	h.add(narrowed, "https://api.example.test/")
	if got := h.sentence(narrowed, "link", "not followed"); !strings.Contains(got, "api.example.test. Change the scope rules") {
		t.Errorf("a target with allow rules says %q", got)
	}
}

func TestASiteThatRedirectsToAHostThatIsNotInScope(t *testing.T) {
	namedServer(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.Host {
		case "example.test":
			http.Redirect(w, r, "http://www.example.test/", http.StatusFound)
		case "www.example.test":
			http.Redirect(w, r, "http://login.example.test/?next=/", http.StatusFound)
		default:
			t.Errorf("a request went to %s", r.Host)
		}
	})
	site, note := siteAndNote(context.Background(), "http://example.test/shop", newScanScope("example.test", nil, nil))
	if want := "www.example.test redirects to login.example.test, which is not in scope, because it was not opened while " +
		"recording and nobody allowed it yet. " + howToAllowHost; site != "http://www.example.test/shop" || note != want {
		t.Errorf("the site is %s and the note %q, want %q", site, note, want)
	}
}

func TestAGoSpiderWhitelistStaysOnTheHostsInScope(t *testing.T) {
	const seed = "https://app.example.test/"
	scope := newScanScope("app.example.test", []string{"api.example.test", "partner.test"}, nil)
	confine := func(cfg GoSpiderURLConfig, auth crawlAuth) (*regexp.Regexp, string) {
		got, note := confineGoSpider(cfg, seed, &auth, scope)
		if got.WhitelistDomain != "" {
			t.Errorf("%+v: the domain whitelist stayed %q", cfg, got.WhitelistDomain)
		}
		return regexp.MustCompile(got.Whitelist), note
	}
	for _, test := range []struct {
		cfg     GoSpiderURLConfig
		auth    crawlAuth
		in, out []string
		noted   bool
	}{
		{GoSpiderURLConfig{}, crawlAuth{}, []string{"app.example.test/"}, []string{"api.example.test/", "cdn.example.test/"}, false},
		// It names the whole domain, of which most hosts are not in scope.
		{GoSpiderURLConfig{Whitelist: "example.test"}, crawlAuth{}, []string{"app.example.test/"}, []string{"cdn.example.test/", "example.test/"}, false},
		{GoSpiderURLConfig{WhitelistDomain: "example.test"}, crawlAuth{}, []string{"app.example.test/"}, []string{"cdn.example.test/"}, false},
		{GoSpiderURLConfig{Whitelist: "api.example.test"}, crawlAuth{}, []string{"api.example.test/v1"}, []string{"cdn.test/?from=api.example.test"}, false},
		{GoSpiderURLConfig{Whitelist: "cdn.example.test"}, crawlAuth{}, []string{"app.example.test/"}, []string{"cdn.example.test/"}, true},
		{GoSpiderURLConfig{Whitelist: `\.js$`}, crawlAuth{}, []string{"app.example.test/a.js", "partner.test/a.js"}, []string{"cdn.example.test/a.js", "app.example.test/a"}, false},
		{GoSpiderURLConfig{Whitelist: `\.js$`}, crawlAuth{Cookie: "sid=1", HostOnly: true}, []string{"app.example.test/a.js"}, []string{"api.example.test/a.js"}, false},
		{GoSpiderURLConfig{Whitelist: `\.js$`}, crawlAuth{Cookie: "sid=1"}, []string{"api.example.test/a.js"}, []string{"partner.test/a.js"}, false},
		{GoSpiderURLConfig{Whitelist: `^https://.*`}, crawlAuth{}, []string{"app.example.test/"}, []string{"cdn.example.test/"}, true},
	} {
		pattern, note := confine(test.cfg, test.auth)
		for _, address := range test.in {
			if !pattern.MatchString("https://" + address) {
				t.Errorf("%+v: %s was left out by %s", test.cfg, address, pattern)
			}
		}
		for _, address := range test.out {
			if pattern.MatchString("https://" + address) {
				t.Errorf("%+v: %s passed %s", test.cfg, address, pattern)
			}
		}
		if (note != "") != test.noted {
			t.Errorf("%+v: note %q", test.cfg, note)
		}
	}
}

func TestFewLinksToOtherSitesAreStored(t *testing.T) {
	scope := newScanScope("app.example.test", nil, nil)
	var links []string
	for i := range 600 {
		links = append(links, fmt.Sprintf("https://api.example.test/%d", i), fmt.Sprintf("https://news.test/%d", i),
			fmt.Sprintf("https://site%d.test/a", i), fmt.Sprintf("https://site%d.test/b", i), "https://api.example.test/0")
	}
	perHost, others := map[string]int{}, 0
	for _, link := range someLinksPerHost(scope, links) {
		perHost[hostOf(link)]++
		if !strings.HasSuffix(hostOf(link), "example.test") {
			others++
		}
	}
	if perHost["api.example.test"] != maxLinksPerSisterHost || perHost["news.test"] != maxLinksPerOtherHost || others != maxLinksToOtherHosts {
		t.Errorf("stored %d of the target's own domain, %d of one other site and %d of all others", perHost["api.example.test"], perHost["news.test"], others)
	}
}

func TestLinksThatWereNotFollowedAreKeptApart(t *testing.T) {
	scope := newScanScope("app.example.test", nil, scopeRulesFor(t, "!off.example.test"))
	urls, beyond := crawledURLs("katana", "https://app.example.test/a\nhttps://api.example.test/v1\nhttps://off.example.test/x\nhttps://cdn.test/a.js\n", scope)
	if strings.Join(urls, " ") != "https://app.example.test/a" || strings.Join(beyond, " ") != "https://api.example.test/v1 https://cdn.test/a.js" {
		t.Errorf("followed %v, not followed %v", urls, beyond)
	}
}
