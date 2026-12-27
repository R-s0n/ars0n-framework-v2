package utils

import (
	"strings"
	"testing"
)

const postedComment = "POST /comment?action=view HTTP/1.1\r\nHost: shop.example.com\r\n" +
	"Content-Type: application/x-www-form-urlencoded\r\nCookie: session=abc\r\n" +
	"Accept-Encoding: gzip\r\nContent-Length: 21\r\n\r\nbody=hello&author=bob"

// A body finding used to be handed over as a plain GET of the URL, which shows nothing at all.
func TestABodyFindingIsReproducedWithItsMethodHeadersAndPayload(t *testing.T) {
	r := BuildFindingReproduction(FindingForRepro{Tool: "dalfox", Kind: "V", Method: "POST",
		InsertionPoint: "body", Param: "body", Payload: "<svg onload=alert(1)>",
		URL: "http://shop.example.com/comment?action=view", VectorRawRequest: postedComment})

	want := "curl -i -sS -X POST 'http://shop.example.com/comment?action=view'" +
		" -H 'Content-Type: application/x-www-form-urlencoded' -H 'Cookie: session=abc'" +
		" --data-binary 'body=%3Csvg+onload%3Dalert%281%29%3E&author=bob'"
	if r.Curl != want {
		t.Errorf("curl\n got %s\nwant %s", r.Curl, want)
	}
	if !strings.Contains(r.RawRequest, "Content-Length: 47\n") {
		t.Errorf("the length no longer matches the body:\n%s", r.RawRequest)
	}
	if r.URL != "" || !strings.Contains(r.Steps[0], "POST") || strings.HasPrefix(r.Steps[0], "Open the URL") {
		t.Errorf("a POST is not a link: %q %q", r.URL, r.Steps[0])
	}
}

func TestPayloadPlacementInABody(t *testing.T) {
	request := func(contentType, body string) string {
		return "POST /a HTTP/1.1\nHost: shop.example.com\nContent-Type: " + contentType + "\n\n" + body
	}
	for _, tc := range []struct{ contentType, body, param, want string }{
		{"application/json", `{"n": 1, "name": {"a":2}, "z":[]}`, "name", `{"n": 1, "name": "<'\">", "z":[]}`},
		{"application/json", `{"n":1}`, "missing", ""},
		{"application/x-www-form-urlencoded", "a=1&b=2", "b", "a=1&b=%3C%27%22%3E"},
		{"application/x-www-form-urlencoded", "a=1", "b", "a=1&b=%3C%27%22%3E"},
		{"multipart/form-data; boundary=x", "--x\n", "b", ""},
	} {
		raw, ok := rawRequestWithBodyValue(request(tc.contentType, tc.body), tc.param, `<'">`)
		_, body, _ := strings.Cut(raw, "\n\n")
		if ok != (tc.want != "") || body != tc.want {
			t.Errorf("%s %s: %v %q, want %q", tc.contentType, tc.param, ok, body, tc.want)
		}
	}
}

func TestCurlCarriesEveryPartOfTheRequest(t *testing.T) {
	for _, tc := range []struct{ raw, target, want string }{
		{"", "https://a.example.com/x", "curl -i -sS 'https://a.example.com/x'"},
		{"GET /x?q=1 HTTP/1.1\nHost: a.example.com\nReferer: it's\n\n", "https://a.example.com/x?q=2",
			`curl -i -sS 'https://a.example.com/x?q=2' -H 'Referer: it'\''s'`},
		{"DELETE /x HTTP/1.1\nHost: a.example.com:8080\n\n", "http://a.example.com:8080/y",
			"curl -i -sS -X DELETE 'http://a.example.com:8080/x'"},
		{"GET /a/../{{7*7}} HTTP/1.1\nHost: a.example.com\n\n", "",
			"curl -i -sS -g --path-as-is 'https://a.example.com/a/../{{7*7}}'"},
	} {
		if got := curlForFinding(tc.raw, tc.target); got != tc.want {
			t.Errorf("\n got %s\nwant %s", got, tc.want)
		}
	}
}

// The arms used to be fixed text with a quote in it. On a numeric parameter both answer with the same
// error page, and the operator concludes that a real finding is false.
func TestBlindArmsComeFromTheToolsOwnPayload(t *testing.T) {
	for _, tc := range []struct {
		payload, observed, first, second string
		timed                            bool
	}{
		{"1 AND 5632=5632", "1", "1 AND 5632=5632", "1 AND 5632=56321", false},
		{"x' AND 04586=4586-- w", "x", "x' AND 04586=4586-- w", "x' AND 04586=45861-- w", false},
		{"x' AND 'ab'='ab", "x", "x' AND 'ab'='ab", "x' AND 'ab'='abx", false},
		{"1 AND SLEEP(5)", "1", "1 AND SLEEP(5)", "1 AND SLEEP(0)", true},
		{"1;WAITFOR DELAY '0:0:5'--", "1", "1;WAITFOR DELAY '0:0:5'--", "1;WAITFOR DELAY '0:0:0'--", true},
		{"1 OR id>0", "7", "7 AND 1=1", "7 AND 1=2", false},
		{"x' OR 'a'>'", "x", "x' AND 1=1-- ", "x' AND 1=2-- ", false},
	} {
		first, second, timed := sqliArms(tc.payload, tc.observed)
		if first != tc.first || second != tc.second || timed != tc.timed {
			t.Errorf("%s: %q %q %v", tc.payload, first, second, timed)
		}
	}
	r := BuildFindingReproduction(FindingForRepro{Tool: "sqlmap", Kind: "boolean-based blind", Method: "GET",
		InsertionPoint: "query", Param: "id", Payload: "id=1 AND 5632=5632", URL: "http://shop.example.com/item?id=1"})
	steps := strings.Join(r.Steps, "\n")
	if strings.Contains(steps, "' AND") || !strings.Contains(steps, "?id=1+AND+5632%3D56321") {
		t.Errorf("the arms do not fit a number:\n%s", steps)
	}
}
