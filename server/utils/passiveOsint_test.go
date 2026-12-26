package utils

import (
	"os"
	"reflect"
	"strings"
	"testing"
)

func TestParseRapidDNSSubdomains(t *testing.T) {
	const page = `<div>Total: <span style="color: #39cfca; ">%N%</span></div><table id="table"><tr><th>Domain</th></tr>%ROWS%</table>`
	build := func(n, rows string) string {
		return strings.NewReplacer("%N%", n, "%ROWS%", rows).Replace(page)
	}

	got, err := parseRapidDNSSubdomains(build("2",
		`<tr><td>API.example.com</td><td>192.0.2.1</td></tr><tr><td>dev.api.example.com</td><td>192.0.2.2</td></tr><tr><td>api.example.com.evil.test</td></tr>`),
		"example.com")
	if err != nil || !reflect.DeepEqual(got, []string{"api.example.com", "dev.api.example.com"}) {
		t.Fatalf("got %v, %v", got, err)
	}

	// Every target below a root domain gets this page. It used to count as a failed source, and with
	// nothing from the other sources the whole scan was shown as failed.
	if got, err := parseRapidDNSSubdomains(build("0", ""), "narrow.example.com"); err != nil || len(got) != 0 {
		t.Fatalf("an empty answer must be zero names without an error, got %v, %v", got, err)
	}

	for name, body := range map[string]string{
		"a page this parser does not know": "<html><title>Just a moment...</title></html>",
		"a total without readable names":   build("120", "<tr><td>changed layout</td></tr>"),
	} {
		if _, err := parseRapidDNSSubdomains(body, "example.com"); err == nil {
			t.Errorf("%s must be an error, not zero names", name)
		}
	}
}

func TestParseHackerTargetSubdomains(t *testing.T) {
	got, err := parseHackerTargetSubdomains("www.example.com,192.0.2.1\r\nmail.example.com,192.0.2.2\nother.test,192.0.2.3\n", "example.com")
	if err != nil || !reflect.DeepEqual(got, []string{"mail.example.com", "www.example.com"}) {
		t.Fatalf("got %v, %v", got, err)
	}
	if got, err := parseHackerTargetSubdomains("error invalid host", "example.com"); err != nil || len(got) != 0 {
		t.Fatalf("an unknown name must be zero names without an error, got %v, %v", got, err)
	}
	for _, body := range []string{"API count exceeded - Increase Quota with Membership", "error check your search parameter"} {
		if _, err := parseHackerTargetSubdomains(body, "example.com"); err == nil {
			t.Errorf("%q must be an error", body)
		}
	}
}

// The scan fails only when no source answered. Zero names from a source that did answer is a result.
func TestPassiveOsintFailsOnlyWhenNoSourceAnswered(t *testing.T) {
	src, err := os.ReadFile("subdomainScrapingUtils.go")
	if err != nil {
		t.Fatal(err)
	}
	text := strings.ReplaceAll(string(src), "\r\n", "\n")
	start := strings.Index(text, "\nfunc ExecuteAndParseSublist3rScan(")
	if start < 0 {
		t.Fatal("ExecuteAndParseSublist3rScan not found")
	}
	body := text[start:]
	body = body[:strings.Index(body[1:], "\nfunc ")+1]
	if !strings.Contains(body, "if len(usedSources) == 0 {") || strings.Contains(body, "len(unique) == 0") {
		t.Error("the scan must fail on no answering source, not on zero names")
	}
	if strings.Contains(strings.ToLower(body), `"otx"`) {
		t.Error("OTX needs an account now and must not be queried")
	}
}
