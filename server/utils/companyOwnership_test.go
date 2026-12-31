package utils

import (
	"fmt"
	"slices"
	"testing"
)

func TestOwnershipRulesSection4(t *testing.T) {
	confirmed := &InvestigateConfirmed{
		Domain:    "northwind.example",
		ByUser:    true,
		Owner:     "NWT Holdings, Inc.",
		Registrar: "Example Registrar LLC",
		Since:     "2004-05-01",
	}

	ctlCerts := map[string][]CTLCertificateSummary{
		// Confirmed domain teaches "Northwind Traders Co., Inc." (issued after registration).
		// An old cert from before registration must NOT be taught.
		"northwind.example": {
			{Org: "Northwind Traders Co., Inc.", First: "2011-08-03", Last: "2026-08-17", Count: 55},
			{Org: "Pre-Registration Old Corp", First: "2001-01-01", Last: "2003-05-01", Count: 2},
		},
		// Round-2 domain: same registrar + newer known-name cert -> teaches "PartFinder Technologies, Inc.".
		"partfinder.example": {
			{Org: "Northwind Traders Co., Inc.", First: "2020-01-10", Last: "2025-06-01", Count: 12},
		},
		// Rule 5: hidden owner, cert newer than registration -> proven.
		"cert-newer.example": {
			{Org: "Northwind Traders Co., Inc.", First: "2021-01-01", Last: "2025-05-01", Count: 5},
		},
		// Rule 6: not registered, once had known-name cert -> was_theirs.
		"old-dropped.example": {
			{Org: "Northwind Traders Co., Inc.", First: "2015-01-01", Last: "2021-03-01", Count: 3},
		},
		// Rule 7: registered again after last known-name cert -> other (2024).
		"regged-again.example": {
			{Org: "Northwind Traders Co., Inc.", First: "2015-01-01", Last: "2022-03-01", Count: 4},
		},
		// Rule 8 hint: cert of known name when registration date is unknown -> 1 hint (maybe).
		"cert-no-date.example": {
			{Org: "Northwind Traders Co., Inc.", First: "2020-01-01", Last: "2025-01-01", Count: 2},
		},
		// Rule 9: similar company name in cert (hidden owner, no hints) -> maybe showing name.
		"similar-health.example": {
			{Org: "Northwind Health, Inc.", First: "2022-01-01", Last: "2025-02-01", Count: 4},
		},
		// Pre-reg org must NOT have been learned, so this domain is NOT proven by it.
		"old-org-test.example": {
			{Org: "Pre-Registration Old Corp", First: "2024-01-01", Last: "2025-01-01", Count: 1},
		},
	}

	netRanges := []WildcardCandidateNetworkRange{
		{CIDR: "198.51.100.0/24", Organization: "Northwind Traders Co Inc"},
	}

	investigateResults := []InvestigateResult{
		// Confirmed domain (Rule 1 proven). Also has a CDN cert org on the live site: that CDN org
		// must NEVER enter known names!
		{
			Domain:    "northwind.example",
			IPAddress: "198.51.100.10",
			Records: &InvestigateRecords{
				State:       "registered",
				Owner:       "NWT Holdings, Inc.",
				Registrar:   "Example Registrar LLC",
				Since:       "2004-05-01",
				NameServers: []string{"ns1.northwind-dns.example", "amy.ns.cloudflare.com"},
			},
			Visit: &InvestigateVisit{
				Answer:   "ok",
				Tracking: []string{"G-NWT123456"},
				Icon:     "sha256:nwticon",
				Page:     "sha256:mainpage",
				Certificate: &InvestigateVisitCert{
					Org:   "Example CDN Inc.",
					Names: []string{"northwind.example"},
					Since: "2026-01-01",
				},
			},
		},
		// Round-2 learning source: same registrar + newer known-name cert -> teaches subsidiary owner.
		{
			Domain:    "partfinder.example",
			IPAddress: "203.0.113.10", // dedicated proven IP (not on any "other" domain)
			Records: &InvestigateRecords{
				State:       "registered",
				Owner:       "PartFinder Technologies, Inc.",
				Registrar:   "Example Registrar LLC",
				Since:       "2010-03-01",
				NameServers: []string{"ns1.partfinder-dns.example"},
			},
			Visit: &InvestigateVisit{Answer: "ok"},
		},
		// Rule 1 via round-2 learned owner ("PartFinder Technologies, Inc.") with punctuation variance.
		{
			Domain:    "partfinder-eu.example",
			IPAddress: "203.0.113.11",
			Records: &InvestigateRecords{
				State:     "registered",
				Owner:     "PARTFINDER TECHNOLOGIES INC",
				Registrar: "Different Registrar",
				Since:     "2021-01-01",
			},
			Visit: &InvestigateVisit{Answer: "ok"},
		},
		// Rule 1 proven domain that ALSO sits on a shared shop IP (203.0.113.99) used by an "other" domain.
		{
			Domain:    "northwind-shop.example",
			IPAddress: "203.0.113.99",
			Records: &InvestigateRecords{
				State:       "registered",
				Owner:       "NWT Holdings Inc",
				NameServers: []string{"ns1.shared-custom-dns.example"},
			},
			Visit: &InvestigateVisit{Answer: "ok"},
		},
		// Rule 2: IP in consolidated_network_ranges with known org (hidden registrant).
		{
			Domain:    "own-net.example",
			IPAddress: "198.51.100.42",
			Records:   &InvestigateRecords{State: "registered", OwnerHidden: true, Since: "2018-01-01"},
			Visit:     &InvestigateVisit{Answer: "no_answer"},
		},
		// Rule 3: readable different owner -> other (also uses shared shop IP 203.0.113.99 and shared NS).
		{
			Domain:    "northwindliquors.example",
			IPAddress: "203.0.113.99",
			Records: &InvestigateRecords{
				State:       "registered",
				Owner:       "Northwind Liquors Inc.",
				Since:       "2012-01-01",
				NameServers: []string{"ns1.shared-custom-dns.example"},
			},
			Visit: &InvestigateVisit{Answer: "ok"},
		},
		// Rule 4: site's own certificate covers domain and names known org -> proven.
		{
			Domain:    "site-cert-ok.example",
			IPAddress: "192.0.2.20",
			Records:   &InvestigateRecords{State: "registered", OwnerHidden: true, Since: "2020-01-01"},
			Visit: &InvestigateVisit{
				Answer: "ok",
				Certificate: &InvestigateVisitCert{
					Org:   "Northwind Traders Co., Inc.",
					Names: []string{"site-cert-ok.example"},
					Since: "2026-01-01",
				},
			},
		},
		// Rule 4 negative: site's own cert names known org, but is for ANOTHER domain (mismatched) -> NOT proven.
		{
			Domain:    "site-cert-mismatch.example",
			IPAddress: "192.0.2.21",
			Records:   &InvestigateRecords{State: "registered", OwnerHidden: true, Since: "2020-01-01"},
			Visit: &InvestigateVisit{
				Answer: "ok",
				Certificate: &InvestigateVisitCert{
					Org:   "Northwind Traders Co., Inc.",
					Names: []string{"someone-else.example"},
					Since: "2026-01-01",
				},
			},
		},
		// CDN cert trap: same CDN org as northwind.example's live cert -> MUST stay none, NEVER proven.
		{
			Domain:    "other-cdn-customer.example",
			IPAddress: "192.0.2.22",
			Records:   &InvestigateRecords{State: "registered", OwnerHidden: true, Since: "2022-01-01"},
			Visit: &InvestigateVisit{
				Answer: "ok",
				Certificate: &InvestigateVisitCert{
					Org:   "Example CDN Inc.",
					Names: []string{"other-cdn-customer.example"},
					Since: "2026-01-01",
				},
			},
		},
		// Rule 5: CTL cert newer than registration -> proven.
		{
			Domain:    "cert-newer.example",
			IPAddress: "192.0.2.23",
			Records:   &InvestigateRecords{State: "registered", OwnerHidden: true, Since: "2019-06-01"},
			Visit:     &InvestigateVisit{Answer: "no_address"},
		},
		// Rule 6a: unregistered + had known-name cert -> was_theirs.
		{
			Domain:    "old-dropped.example",
			IPAddress: "N/A",
			Records:   &InvestigateRecords{State: "not_registered"},
			Visit:     &InvestigateVisit{Answer: "no_address"},
		},
		// Rule 6b: unregistered + never had known-name cert -> none.
		{
			Domain:    "never-registered.example",
			IPAddress: "N/A",
			Records:   &InvestigateRecords{State: "not_registered"},
			Visit:     &InvestigateVisit{Answer: "no_address"},
		},
		// Rule 7: registered again in 2024 after 2022 cert -> other with value "2024".
		{
			Domain:    "regged-again.example",
			IPAddress: "192.0.2.24",
			Records:   &InvestigateRecords{State: "registered", OwnerHidden: true, Since: "2024-07-15"},
			Visit:     &InvestigateVisit{Answer: "ok"},
		},
		// Rule 8 (likely, 2 hints): redirect to proven domain + tracking ID of proven domain.
		{
			Domain:    "likely-two-hints.example",
			IPAddress: "192.0.2.25",
			Records:   &InvestigateRecords{State: "registered", OwnerHidden: true, Since: "2021-01-01"},
			Visit: &InvestigateVisit{
				Answer:   "ok",
				GoesTo:   "northwind.example",
				Tracking: []string{"G-NWT123456"},
			},
		},
		// Rule 8 (likely, 2 hints): site icon + custom NS of proven domain.
		{
			Domain:    "likely-icon-ns.example",
			IPAddress: "192.0.2.26",
			Records: &InvestigateRecords{
				State:       "registered",
				OwnerHidden: true,
				Since:       "2021-01-01",
				NameServers: []string{"ns1.northwind-dns.example"},
			},
			Visit: &InvestigateVisit{
				Answer: "ok",
				Icon:   "sha256:nwticon",
			},
		},
		// Rule 8 (maybe, 1 combined hint): BOTH proven NS AND proven IP count as ONLY 1 hint together!
		{
			Domain:    "ns-and-ip-one-hint.example",
			IPAddress: "203.0.113.10", // matches partfinder.example
			Records: &InvestigateRecords{
				State:       "registered",
				OwnerHidden: true,
				Since:       "2021-01-01",
				NameServers: []string{"ns1.partfinder-dns.example"}, // also matches partfinder.example
			},
			Visit: &InvestigateVisit{Answer: "ok"},
		},
		// Rule 8 (maybe, 1 hint): cert of known name when registration date is unknown.
		{
			Domain:    "cert-no-date.example",
			IPAddress: "192.0.2.27",
			Records:   &InvestigateRecords{State: "unknown", OwnerHidden: false, Since: ""},
			Visit:     &InvestigateVisit{Answer: "ok"},
		},
		// Shared big-provider NS (Cloudflare) must NOT count as a hint -> none.
		{
			Domain:    "big-provider-ns.example",
			IPAddress: "192.0.2.28",
			Records: &InvestigateRecords{
				State:       "registered",
				OwnerHidden: true,
				NameServers: []string{"amy.ns.cloudflare.com"},
			},
			Visit: &InvestigateVisit{Answer: "ok"},
		},
		// Shared shop IP + custom NS also seen on "other" domain -> neither counts -> none.
		{
			Domain:    "shared-shop-addr.example",
			IPAddress: "203.0.113.99",
			Records: &InvestigateRecords{
				State:       "registered",
				OwnerHidden: true,
				NameServers: []string{"ns1.shared-custom-dns.example"},
			},
			Visit: &InvestigateVisit{Answer: "ok"},
		},
		// Rule 9: similar company name in certificate -> maybe showing "Northwind Health, Inc.".
		{
			Domain:    "similar-health.example",
			IPAddress: "192.0.2.29",
			Records:   &InvestigateRecords{State: "registered", OwnerHidden: true, Since: "2020-01-01"},
			Visit:     &InvestigateVisit{Answer: "ok"},
		},
		// Rule 10: company name on the page NEVER counts -> none.
		{
			Domain:       "page-words-only.example",
			IPAddress:    "192.0.2.30",
			CompanyMatch: true,
			Records:      &InvestigateRecords{State: "registered", OwnerHidden: true, Since: "2020-01-01"},
			Visit:        &InvestigateVisit{Answer: "ok", Page: "sha256:empty403", Empty: true},
		},
		// Duplicate page hash check (shares sha256:empty403 with page-words-only.example).
		{
			Domain:    "old-org-test.example",
			IPAddress: "192.0.2.31",
			Records:   &InvestigateRecords{State: "registered", OwnerHidden: true, Since: "2020-01-01"},
			Visit:     &InvestigateVisit{Answer: "ok", Page: "sha256:empty403", Empty: true},
		},
	}

	consolidated := make([]string, 0, len(investigateResults)+1)
	for _, r := range investigateResults {
		consolidated = append(consolidated, r.Domain)
	}
	consolidated = append(consolidated, "not-in-run.example")

	got := EvaluateWildcardCandidates(WildcardCandidatesInput{
		CompanyName:        "Northwind",
		Confirmed:          confirmed,
		Consolidated:       consolidated,
		InvestigateResults: investigateResults,
		CTLCertificates:    ctlCerts,
		NetworkRanges:      netRanges,
		NowYear:            2026,
	})

	byDom := map[string]WildcardCandidateDomain{}
	for _, d := range got.Domains {
		byDom[d.Domain] = d
	}

	wantWhose := map[string]string{
		"northwind.example":          "proven",
		"partfinder.example":         "proven",
		"partfinder-eu.example":      "proven",
		"northwind-shop.example":     "proven",
		"own-net.example":            "proven",
		"northwindliquors.example":   "other",
		"site-cert-ok.example":       "proven",
		"site-cert-mismatch.example": "none",
		"other-cdn-customer.example": "none",
		"cert-newer.example":         "proven",
		"old-dropped.example":        "was_theirs",
		"never-registered.example":   "none",
		"regged-again.example":       "other",
		"likely-two-hints.example":   "likely",
		"likely-icon-ns.example":     "likely",
		"ns-and-ip-one-hint.example": "maybe",
		"cert-no-date.example":       "maybe",
		"big-provider-ns.example":    "none",
		"shared-shop-addr.example":   "none",
		"similar-health.example":     "maybe",
		"page-words-only.example":    "none",
		"old-org-test.example":       "none",
		"not-in-run.example":         "unchecked",
	}

	for dom, want := range wantWhose {
		if d, ok := byDom[dom]; !ok {
			t.Errorf("missing domain %s", dom)
		} else if d.Whose != want {
			t.Errorf("%s: whose=%q, want %q (signs=%+v)", dom, d.Whose, want, d.Signs)
		}
	}

	// Verify specific sign codes/values.
	if s := byDom["regged-again.example"].Signs; len(s) == 0 || s[0].Code != "registered_again" || s[0].Value != "2024" {
		t.Errorf("regged-again signs = %+v, want registered_again=2024", s)
	}
	if s := byDom["similar-health.example"].Signs; len(s) == 0 || s[0].Code != "similar_certificate" || s[0].Value != "Northwind Health, Inc." {
		t.Errorf("similar-health signs = %+v, want similar_certificate=Northwind Health, Inc.", s)
	}
	if byDom["page-words-only.example"].SamePageAs != 1 {
		t.Errorf("page-words-only same_page_as = %d, want 1", byDom["page-words-only.example"].SamePageAs)
	}
	// Verify counts grouping: theirs = proven + likely (9), maybe = maybe + was_theirs (4), none = 7, other = 2, unchecked = 1.
	if got.Counts.Theirs != 9 || got.Counts.Maybe != 4 || got.Counts.None != 7 || got.Counts.Other != 2 || got.Counts.Unchecked != 1 || got.Counts.All != 23 {
		t.Errorf("unexpected counts: %+v", got.Counts)
	}
}

func TestPointsScoringSection5(t *testing.T) {
	// Names below: 0, mid (55 -> 21), limit (880 -> 30).
	if g := scoreNamesBelow(0); g != 0 {
		t.Errorf("scoreNamesBelow(0) = %d, want 0", g)
	}
	if g := scoreNamesBelow(55); g != 21 {
		t.Errorf("scoreNamesBelow(55) = %d, want 21", g)
	}
	if g := scoreNamesBelow(880); g != 30 {
		t.Errorf("scoreNamesBelow(880) = %d, want 30", g)
	}

	// Test names: 0, mid (11 -> 10), limit (301 -> 20), plus splitting rules.
	if g := scoreTestNames(0); g != 0 {
		t.Errorf("scoreTestNames(0) = %d, want 0", g)
	}
	if g := scoreTestNames(11); g != 10 {
		t.Errorf("scoreTestNames(11) = %d, want 10", g)
	}
	if g := scoreTestNames(301); g != 20 {
		t.Errorf("scoreTestNames(301) = %d, want 20", g)
	}
	for _, yes := range []string{"dev", "dev2-checkout", "access.stage", "vpn2", "sso-test", "gw1", "api.preprod", "admin-qa", "uat.portal", "sandbox9"} {
		if !isInterestingSubdomain(yes) {
			t.Errorf("expected %q to match interesting subdomain word", yes)
		}
	}
	for _, no := range []string{"www", "shop", "assets", "developer-blog", "testing", "stagingarea", "administrator"} {
		if isInterestingSubdomain(no) {
			t.Errorf("expected %q NOT to match interesting subdomain word", no)
		}
	}

	// Forgotten: 0, copyright >= 3y (10), mismatched (15), expired (20), self-signed (25), highest only.
	if g := scoreForgotten(nil, &InvestigateVisit{CopyrightYear: 2025}, 2026); g != 0 {
		t.Errorf("fresh copyright = %d, want 0", g)
	}
	if g := scoreForgotten(nil, &InvestigateVisit{CopyrightYear: 2023}, 2026); g != 10 {
		t.Errorf("3y old copyright = %d, want 10", g)
	}
	if g := scoreForgotten(&SSLInfo{IsMismatched: true}, &InvestigateVisit{CopyrightYear: 2019}, 2026); g != 15 {
		t.Errorf("mismatched + old copyright = %d, want 15 (highest only)", g)
	}
	if g := scoreForgotten(&SSLInfo{IsExpired: true, IsMismatched: true}, &InvestigateVisit{CopyrightYear: 2019}, 2026); g != 20 {
		t.Errorf("expired + mismatched = %d, want 20 (highest only)", g)
	}
	if g := scoreForgotten(&SSLInfo{IsSelfSigned: true, IsExpired: true, IsMismatched: true}, &InvestigateVisit{CopyrightYear: 2019}, 2026); g != 25 {
		t.Errorf("self-signed + expired + mismatched + old copyright = %d, want 25 (highest only)", g)
	}

	// Easy to miss: 0 when company or confirmed domain stem appears, 15 when neither does.
	if g := scoreEasyToMiss("northwind-canada.example", "Northwind", "northwind.example"); g != 0 {
		t.Errorf("contains company name = %d, want 0", g)
	}
	if g := scoreEasyToMiss("nwt-portal.example", "Northwind Traders", "nwt.example"); g != 0 {
		t.Errorf("contains confirmed stem = %d, want 0", g)
	}
	if g := scoreEasyToMiss("partfinder.example", "Northwind", "northwind.example"); g != 15 {
		t.Errorf("easy to miss = %d, want 15", g)
	}

	// Try now: 0, 5 (200 + title), 10 (sign-in).
	if g := scoreTryNow(&HTTPInfo{StatusCode: 403, Title: "Denied"}, &InvestigateVisit{SignIn: false}); g != 0 {
		t.Errorf("403 non-signin = %d, want 0", g)
	}
	if g := scoreTryNow(&HTTPInfo{StatusCode: 200, Title: ""}, &InvestigateVisit{SignIn: false}); g != 0 {
		t.Errorf("200 empty title = %d, want 0", g)
	}
	if g := scoreTryNow(&HTTPInfo{StatusCode: 200, Title: "Northwind Portal"}, &InvestigateVisit{SignIn: false}); g != 5 {
		t.Errorf("200 with title = %d, want 5", g)
	}
	if g := scoreTryNow(&HTTPInfo{StatusCode: 200, Title: "Sign in"}, &InvestigateVisit{SignIn: true}); g != 10 {
		t.Errorf("sign-in page = %d, want 10", g)
	}

	// End-to-end CTL parsing + sample ordering + suggestions.
	var lines []string
	for i := 0; i < 60; i++ {
		lines = append(lines, fmt.Sprintf("app%d.northwind.example", i))
	}
	lines = append(lines, "vpn2.northwind.example", "access.stage.northwind.example", "dev.partfinder.example", "www.partfinder.example")
	ctlRaw := ""
	for _, l := range lines {
		ctlRaw += l + "\n"
	}
	got := EvaluateWildcardCandidates(WildcardCandidatesInput{
		CompanyName:  "Northwind",
		Consolidated: []string{"northwind.example", "partfinder.example"},
		CTLRawResult: ctlRaw,
		NowYear:      2026,
	})
	if len(got.Suggestions) != 2 || got.Suggestions[0].Domain != "northwind.example" || got.Suggestions[0].Names != 62 {
		t.Errorf("unexpected suggestions: %+v", got.Suggestions)
	}
	if got.Domains[0].Domain != "northwind.example" || !slices.Contains(got.Domains[0].Sample, "vpn2") || !slices.Contains(got.Domains[0].Sample, "access.stage") {
		t.Errorf("expected test subdomains prioritized in sample, got %+v", got.Domains[0])
	}
}

func TestLegacyInvestigateRunMarksDomainsUnchecked(t *testing.T) {
	got := EvaluateWildcardCandidates(WildcardCandidatesInput{
		CompanyName:  "Northwind",
		Consolidated: []string{"northwind.example", "partfinder.example"},
		InvestigateResults: []InvestigateResult{
			{Domain: "northwind.example", IPAddress: "198.51.100.1", HTTP: &HTTPInfo{StatusCode: 200, Title: "Northwind"}},
		},
		NowYear: 2026,
	})
	if !got.LegacyRun {
		t.Fatalf("expected LegacyRun=true for results without records/visit")
	}
	if got.Counts.Unchecked != 2 || got.Counts.All != 2 {
		t.Errorf("expected all domains unchecked on legacy run, got %+v", got.Counts)
	}
}

func TestOwnershipOfAConfirmedDomainWithoutAReadableRecord(t *testing.T) {
	evaluate := func(byUser bool, records *InvestigateRecords, certs map[string][]CTLCertificateSummary) map[string]WildcardCandidateDomain {
		out := EvaluateWildcardCandidates(WildcardCandidatesInput{
			CompanyName:     "Northwind",
			Confirmed:       &InvestigateConfirmed{Domain: "northwind.example", ByUser: byUser},
			Consolidated:    []string{"northwind.example", "partfinder.example", "nwt-login.example"},
			CTLCertificates: certs,
			InvestigateResults: []InvestigateResult{
				{Domain: "northwind.example", IPAddress: "198.51.100.10", Records: records},
				{Domain: "partfinder.example", IPAddress: "198.51.100.20", Records: &InvestigateRecords{State: "registered", OwnerHidden: true, Since: "2019-01-01"}},
				{Domain: "nwt-login.example", IPAddress: "198.51.100.30", Records: &InvestigateRecords{State: "registered", OwnerHidden: true, Since: "2019-01-01"},
					Visit: &InvestigateVisit{Answer: "ok", GoesTo: "northwind.example"}},
			},
			NowYear: 2026,
		})
		byDomain := map[string]WildcardCandidateDomain{}
		for _, d := range out.Domains {
			byDomain[d.Domain] = d
		}
		return byDomain
	}

	// The user confirmed it, so a hidden owner does not make the company's main domain "no link found",
	// and a domain that redirects to it has a hint.
	hidden := &InvestigateRecords{State: "registered", OwnerHidden: true, Since: "2004-05-01"}
	got := evaluate(true, hidden, nil)
	if d := got["northwind.example"]; d.Whose != "proven" || d.Signs[0].Code != "confirmed" {
		t.Errorf("confirmed domain with a hidden owner = %s %+v, want proven, confirmed first", d.Whose, d.Signs)
	}
	if d := got["nwt-login.example"]; d.Whose != "maybe" || d.Signs[0].Code != "redirects_to" {
		t.Errorf("domain that redirects to the confirmed one = %s %+v, want maybe", d.Whose, d.Signs)
	}
	// A suggestion that nobody confirmed proves nothing.
	if d := evaluate(false, hidden, nil)["northwind.example"]; d.Whose != "none" {
		t.Errorf("unconfirmed suggestion with a hidden owner = %s, want none", d.Whose)
	}

	// No public registry for its ending: only the newest certificate names the company.
	unknown := &InvestigateRecords{State: "unknown"}
	got = evaluate(true, unknown, map[string][]CTLCertificateSummary{
		"northwind.example": {
			{Org: "Northwind Traders Co., Inc.", First: "2018-01-01", Last: "2026-08-17", Count: 9},
			{Org: "Previous Owner Ltd", First: "2003-01-01", Last: "2006-01-01", Count: 1},
		},
		"partfinder.example": {{Org: "Northwind Traders Co., Inc.", First: "2020-01-10", Last: "2025-06-01", Count: 12}},
		"nwt-login.example":  {{Org: "Previous Owner Ltd", First: "2020-01-10", Last: "2025-06-01", Count: 12}},
	})
	if d := got["partfinder.example"]; d.Whose != "proven" || d.Signs[0].Code != "certificate" {
		t.Errorf("certificate of the name on the confirmed domain = %s %+v, want proven", d.Whose, d.Signs)
	}
	if d := got["nwt-login.example"]; d.Whose == "proven" {
		t.Errorf("an old certificate on the confirmed domain must not teach a name, got %+v", d.Signs)
	}
}

func TestPrivacyServicesAreNotOwners(t *testing.T) {
	for _, name := range []string{"Private by Design, LLC", "Захист персональних даних", "REDACTED FOR PRIVACY", "Domains By Proxy, LLC"} {
		if !isHiddenOwner(name) {
			t.Errorf("%q must count as a hidden owner", name)
		}
	}
	for _, name := range []string{"Northwind Traders Co., Inc.", "Design by Northwind"} {
		if isHiddenOwner(name) {
			t.Errorf("%q is a real owner", name)
		}
	}
}

// evaluateNextToNorthwind judges domains next to a confirmed northwind.example whose certificates teach
// "Northwind Traders Co., Inc.". certs nil means that no certificate search was stored.
func evaluateNextToNorthwind(domains []InvestigateResult, certs map[string][]CTLCertificateSummary) WildcardCandidatesComputed {
	confirmed := InvestigateResult{
		Domain: "northwind.example", IPAddress: "198.51.100.7",
		Records: &InvestigateRecords{State: "registered", Owner: "NWT Holdings, Inc.", Registrar: "MarkMonitor Inc.", Since: "2004-05-01",
			NameServers: []string{"ns-1.awsdns-01.com", "ns-2.awsdns-02.net", "ns-3.awsdns-03.org", "ns-4.awsdns-04.co.uk"}},
		Visit: &InvestigateVisit{Answer: "ok"},
	}
	if certs != nil {
		certs["northwind.example"] = []CTLCertificateSummary{{Org: "Northwind Traders Co., Inc.", First: "2011-08-03", Last: "2026-08-17", Count: 55}}
	}
	all := append([]InvestigateResult{confirmed}, domains...)
	var names []string
	for _, r := range all {
		names = append(names, r.Domain)
	}
	return EvaluateWildcardCandidates(WildcardCandidatesInput{
		CompanyName: "Northwind Traders", Consolidated: names, InvestigateResults: all, CTLCertificates: certs, NowYear: 2026,
		Confirmed: &InvestigateConfirmed{Domain: "northwind.example", Owner: "NWT Holdings, Inc.", Registrar: "MarkMonitor Inc.", Since: "2004-05-01", ByUser: true},
	})
}

func hiddenOwner(registrar, since string, nameServers ...string) *InvestigateRecords {
	return &InvestigateRecords{State: "registered", OwnerHidden: true, Registrar: registrar, Since: since, NameServers: nameServers}
}

func TestOnlyFreshProofProvesAndWeakHintsNeedAStrongOne(t *testing.T) {
	theirs := func(last string) []CTLCertificateSummary {
		return []CTLCertificateSummary{{Org: "Northwind Traders Co., Inc.", First: "2009-01-01", Last: last, Count: 1}}
	}
	ok := func() *InvestigateVisit { return &InvestigateVisit{Answer: "ok"} }
	const mm, mmCanada, shop = "MarkMonitor Inc.", "MarkMonitor International Canada Ltd.", "Example Registrar"

	cases := []struct {
		name  string
		res   InvestigateResult
		certs []CTLCertificateSummary
		whose string
		signs []string
	}{
		{"a recent certificate proves", InvestigateResult{Records: hiddenOwner(shop, "2008-01-01"), Visit: ok()}, theirs("2023-02-01"), "proven", []string{"certificate"}},
		{"an old certificate is one hint", InvestigateResult{Records: hiddenOwner(shop, "2008-01-01"), Visit: ok()}, theirs("2022-12-31"), "maybe", []string{"old_certificate"}},
		{"the same corporate registrar supports it, under its name in another country", InvestigateResult{Records: hiddenOwner(mmCanada, "2008-01-01"), Visit: ok()}, theirs("2015-01-01"), "likely", []string{"old_certificate", "same_registrar"}},
		{"a sold domain sends its visitors elsewhere", InvestigateResult{IPAddress: "198.51.100.7", Records: hiddenOwner(mm, "2008-01-01"), Visit: &InvestigateVisit{Answer: "ok", GoesTo: "gamesite.example"}}, theirs("2011-01-01"), "maybe", []string{"old_certificate", "same_ip", "same_registrar", "goes_elsewhere"}},
		{"address and registrar alone say nothing", InvestigateResult{IPAddress: "198.51.100.7", Records: hiddenOwner(mm, "2015-01-01"), Visit: ok()}, nil, "none", nil},
		{"one shared name server of four is chance", InvestigateResult{Records: hiddenOwner(shop, "2015-01-01", "ns-1.awsdns-01.com", "ns-20.awsdns-20.net", "ns-30.awsdns-30.org", "ns-40.awsdns-40.co.uk"), Visit: ok()}, nil, "none", nil},
		{"the whole set of name servers is a hint", InvestigateResult{Records: hiddenOwner(shop, "2015-01-01", "NS-4.awsdns-04.co.uk.", "ns-3.awsdns-03.org", "ns-2.awsdns-02.net", "ns-1.awsdns-01.com"), Visit: ok()}, nil, "maybe", []string{"same_ns"}},
		{"its own live certificate beats another owner in the record", InvestigateResult{Records: &InvestigateRecords{State: "registered", Owner: "Brand Keeper Ltd.", Since: "2015-01-01"}, Visit: &InvestigateVisit{Answer: "ok", Certificate: &InvestigateVisitCert{Org: "Northwind Traders Co., Inc.", Names: []string{"case.example"}}}}, nil, "likely", []string{"site_certificate", "registered_other"}},
		{"a similar name on a certificate from before the registration is somebody else's past", InvestigateResult{Records: hiddenOwner(shop, "2025-03-01"), Visit: ok()}, []CTLCertificateSummary{{Org: "Northwind Traders Construction", First: "2020-01-01", Last: "2021-01-01", Count: 1}}, "none", nil},
		{"the registrar did not answer", InvestigateResult{Records: &InvestigateRecords{State: "registered", Since: "2015-01-01", OwnerUnread: true}, Visit: ok()}, nil, "none", []string{"owner_unread"}},
	}
	for _, c := range cases {
		c.res.Domain = "case.example"
		certs := map[string][]CTLCertificateSummary{}
		if c.certs != nil {
			certs["case.example"] = c.certs
		}
		got := evaluateNextToNorthwind([]InvestigateResult{c.res}, certs)
		row := got.Domains[slices.IndexFunc(got.Domains, func(d WildcardCandidateDomain) bool { return d.Domain == "case.example" })]
		var codes []string
		for _, s := range row.Signs {
			if s.Code != "owner_hidden" {
				codes = append(codes, s.Code)
			}
		}
		if row.Whose != c.whose || !slices.Equal(codes, c.signs) {
			t.Errorf("%s: %s %v, want %s %v", c.name, row.Whose, codes, c.whose, c.signs)
		}
		wantMissing := 0
		if c.res.Records.OwnerUnread {
			wantMissing = 1
		}
		if got.RecordsMissing != wantMissing {
			t.Errorf("%s: records missing = %d, want %d", c.name, got.RecordsMissing, wantMissing)
		}
	}
}

func TestASimilarOwnerStaysOpenUntilTheCertificateSearchRan(t *testing.T) {
	subsidiary := InvestigateResult{Domain: "case.example", Visit: &InvestigateVisit{Answer: "ok"},
		Records: &InvestigateRecords{State: "registered", Owner: "Northwind Traders Canada Ltd.", Since: "2010-01-01", Registrar: "Example Registrar"}}
	stranger := InvestigateResult{Domain: "stranger.example", Visit: &InvestigateVisit{Answer: "ok"},
		Records: &InvestigateRecords{State: "registered", Owner: "Fabrikam Ltd.", Since: "2010-01-01"}}
	for _, c := range []struct {
		certs map[string][]CTLCertificateSummary
		whose string
		code  string
	}{{nil, "maybe", "similar_owner"}, {map[string][]CTLCertificateSummary{}, "other", "registered_other"}} {
		got := evaluateNextToNorthwind([]InvestigateResult{subsidiary, stranger}, c.certs)
		for _, d := range got.Domains {
			if d.Domain == "case.example" && (d.Whose != c.whose || d.Signs[0].Code != c.code) {
				t.Errorf("certificates %v: subsidiary = %s %+v, want %s %s", c.certs != nil, d.Whose, d.Signs, c.whose, c.code)
			}
			if d.Domain == "stranger.example" && d.Whose != "other" {
				t.Errorf("certificates %v: stranger = %s, want other", c.certs != nil, d.Whose)
			}
		}
	}
}

func TestTheConfirmedSiteTeachesItsNameButNeverItsCDN(t *testing.T) {
	for org, want := range map[string]bool{"Northwind Traders Co., Inc.": true, "Example CDN Inc.": false} {
		known, _ := buildKnownCompanyNames("Northwind Traders", &InvestigateConfirmed{Domain: "northwind.example"}, map[string]*InvestigateResult{
			"northwind.example": {Domain: "northwind.example", Visit: &InvestigateVisit{Certificate: &InvestigateVisitCert{Org: org, Names: []string{"*.northwind.example", "northwind.example"}}}},
		}, nil, 2026)
		if got := known[normalizeOwnerName(org)] != ""; got != want {
			t.Errorf("%s learned = %v, want %v", org, got, want)
		}
	}
}

func TestSimilarCompanyNames(t *testing.T) {
	for _, c := range []struct {
		org, company string
		want         bool
	}{
		{"Blue Harbor Canada Ltd.", "Blue Harbor", true},
		{"BLUE HARBOR EUROPE LIMITED", "Blue Harbor", true},
		{"Blue Garden Harbor", "Blue Harbor", false},
		{"Old Town Blue Harbor, Inc", "Blue Harbor", false},
		{"Garden Blue Harbor", "Blue Harbor", false},
		{"Contoso Health", "Contoso Pharmaceuticals", true},
		{"United Bakery", "United Widgets", false},
		{"Domains By Proxy, LLC", "Domains", false},
	} {
		if got := isSimilarCompanyName(c.org, c.company, nil); got != c.want {
			t.Errorf("isSimilarCompanyName(%q, %q) = %v, want %v", c.org, c.company, got, c.want)
		}
	}
}
