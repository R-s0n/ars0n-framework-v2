package utils

import (
	"strings"
	"testing"
)

func TestCurlCredentialLines(t *testing.T) {
	cases := map[string]struct {
		raw, host string
		want      []string
	}{
		"single quotes, continued lines": {
			"curl 'https://app.example.com/a?b=1&c=2' \\\n  -H 'accept: */*' \\\n  -b 'sid=1; theme=dark' \\\n  --data-raw '{\"a\":1}'",
			"app.example.com", []string{"accept: */*", "Cookie: sid=1; theme=dark"}},
		"double quotes with escapes": {
			`curl "https://app.example.com/" --header "Authorization: Bearer a.b" --cookie "q=\"x\""`,
			"app.example.com", []string{"Authorization: Bearer a.b", `Cookie: q="x"`}},
		"windows": {
			"curl ^\"https://app.example.com/^\" ^\r\n  -H ^\"Cookie: sid=a^%2Fb^\" ^\r\n  --compressed",
			"app.example.com", []string{"Cookie: sid=a%2Fb"}},
		"ansi quoting": {
			`curl https://app.example.com/ -H $'Cookie: sid=wow\u0021; n=it\'s'`,
			"app.example.com", []string{"Cookie: sid=wow!; n=it's"}},
		"joined options": {
			`$ curl -sH'Cookie: sid=1' -o /tmp/-H --header='X-Api-Key: k' --url https://app.example.com/`,
			"app.example.com", []string{"Cookie: sid=1", "X-Api-Key: k"}},
	}
	for name, tc := range cases {
		if !isCurlCommand(tc.raw) {
			t.Errorf("%s: not recognised as a curl command", name)
		}
		lines, host, err := curlCredentialLines(tc.raw)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if strings.Join(lines, "|") != strings.Join(tc.want, "|") || host != tc.host {
			t.Errorf("%s: got %q for %q, want %q for %q", name, lines, host, tc.want, tc.host)
		}
	}

	if _, _, err := curlCredentialLines("curl 'https://app.example.com/' -H 'Cookie: sid=1"); err == nil || !strings.Contains(err.Error(), "cut off") {
		t.Errorf("an unclosed quote gave %v", err)
	}
	for _, raw := range []string{"curl_session=1; b=2", "Cookie: tool=curl", "sid=1"} {
		if isCurlCommand(raw) {
			t.Errorf("%q was taken for a curl command", raw)
		}
	}
}
