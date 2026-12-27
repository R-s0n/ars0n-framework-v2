package utils

import (
	"encoding/json"
	"sort"
	"strings"
	"testing"
)

func katanaTestLine(t *testing.T, endpoint, body string, headers map[string]any) string {
	t.Helper()
	line, err := json.Marshal(map[string]any{
		"request":  map[string]any{"endpoint": endpoint},
		"response": map[string]any{"status_code": 200, "headers": headers, "body": body},
	})
	if err != nil {
		t.Fatal(err)
	}
	return string(line)
}

func TestKatanaCompanyFindsCloudAssetsInPageContent(t *testing.T) {
	body := `<script src="https://example-assets.s3.amazonaws.com/app.js"></script>
		<a href="/go?to=https%3A%2F%2Fexample-files.s3.eu-west-1.amazonaws.com%2Fa">x</a>
		<script>var api="\u002F\u002Fexample-api.azurewebsites.net", p="https://s3.amazonaws.com/example-path/x"</script>`
	out := katanaTestLine(t, "https://example.com/", body, map[string]any{
		"Content-Security-Policy": "img-src https://d111example.cloudfront.net",
		"X-Amz-Meta-Origin":       "example-origin.s3.amazonaws.com",
		"Server":                  "ignored.cloudfront.net",
	})

	assets, pages := ParseKatanaResults("example.com", out+"\n"+out)
	if pages != 2 {
		t.Errorf("pages = %d, want 2", pages)
	}
	got := []string{}
	for _, a := range assets {
		got = append(got, a.Service+" "+a.URL)
		if !strings.Contains(a.Description, "(source: https://example.com/)") {
			t.Errorf("the page is not named as the source: %q", a.Description)
		}
	}
	sort.Strings(got)
	assertStrings(t, got, []string{
		"aws_cloudfront https://d111example.cloudfront.net",
		"aws_s3 https://example-assets.s3.amazonaws.com",
		"aws_s3 https://example-files.s3.eu-west-1.amazonaws.com",
		"aws_s3 https://example-origin.s3.amazonaws.com",
		"aws_s3 https://s3.amazonaws.com/example-path",
		"azure_webapp https://example-api.azurewebsites.net",
	}, "assets")
}

// A pattern whose fixed part is missing from katanaCloudRoots would never be tried.
func TestEveryKatanaCloudPatternHasARoot(t *testing.T) {
	for _, p := range katanaCloudPatternSources {
		for _, alternative := range strings.Split(p.pattern, "|") {
			plain := strings.ReplaceAll(alternative, `\.`, ".")
			found := false
			for _, root := range katanaCloudRoots {
				found = found || strings.Contains(plain, root)
			}
			if !found {
				t.Errorf("%s %s: no entry of katanaCloudRoots is part of %s", p.provider, p.service, alternative)
			}
		}
	}
}

func TestAmassCompanyRecordTypesMatchTheWholeRelation(t *testing.T) {
	cloud, records := ParseAmassEnumResultsDomainCentric("example.com", strings.Join([]string{
		"example.com (FQDN) --> a_record --> 192.0.2.1 (IPAddress)",
		"example.com (FQDN) --> aaaa_record --> 2001:db8::1 (IPAddress)",
		"example.com (FQDN) --> ns_record --> ns-1.awsdns-01.com (FQDN)",
		"example.com (FQDN) --> mx_record --> mail.google.com (FQDN)",
		"app.example.com (FQDN) --> cname_record --> d111example.cloudfront.net (FQDN)",
		"example.com (FQDN) --> node --> app.example.com (FQDN)",
	}, "\n"))
	got := []string{}
	for _, r := range records {
		got = append(got, r.Type)
	}
	assertStrings(t, got, []string{"A", "AAAA", "NS", "MX", "CNAME"}, "record types")
	if len(cloud) != 1 || cloud[0].Domain != "d111example.cloudfront.net" {
		t.Errorf("name and mail servers of a provider must not become cloud assets, got %+v", cloud)
	}
	if got := amassRecordType("example.com (FQDN) --> soa_record --> ns1.example.net (FQDN)"); got != "SOA" {
		t.Errorf("soa_record = %q, want SOA", got)
	}
}
