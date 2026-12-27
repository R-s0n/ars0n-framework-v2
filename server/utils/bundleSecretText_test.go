package utils

import (
	"encoding/hex"
	"encoding/json"
	"net/url"
	"regexp"
	"strings"
	"testing"
)

func testRedactor(t *testing.T) *exportRedactor {
	t.Helper()
	r, err := newExportRedactor(nil)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

var reMark = regexp.MustCompile(`\[REDACTED-[0-9a-f]{10}\]`)

func TestExportTextHidesNamedFields(t *testing.T) {
	r := testRedactor(t)
	// # stands for a mark.
	for in, want := range map[string]string{
		"email=a%40example.com&password=hunter2&next=%2F":                                          "email=a%40example.com&password=#&next=%2F",
		"user[password]=hunter2&user[name]=al":                                                     "user[password]=#&user[name]=al",
		"user%5Bpassword%5D=hunter2":                                                               "user%5Bpassword%5D=#",
		"password=it's123&x=1":                                                                     "password=#&x=1",
		"curl -d 'user=al&password=hunter2' https://x.test/":                                       "curl -d 'user=al&password=#' https://x.test/",
		"https://x.test/cb#access_token=abc&state=1":                                               "https://x.test/cb#access_token=#&state=1",
		"/r?to=https%3A%2F%2Fx.test%3Ftoken%3Dabc%26a%3D1":                                         "/r?to=https%3A%2F%2Fx.test%3Ftoken%3D#%26a%3D1",
		`{"user":"al","password":"hun\"ter2","n":1}`:                                               `{"user":"al","password":"#","n":1}`,
		`{"accessToken" : "a1", "apiKey":"k1","otp":123456}`:                                       `{"accessToken" : "#", "apiKey":"#","otp":"#"}`,
		`{"body":"{\"refresh_token\":\"r1\",\"x\":\"y\"}"}`:                                        `{"body":"{\"refresh_token\":\"#\",\"x\":\"y\"}"}`,
		`{"a":"{\"b\":\"{\\\"token\\\":\\\"r1\\\"}\"}"}`:                                           `{"a":"{\"b\":\"{\\\"token\\\":\\\"#\\\"}\"}"}`,
		`{"access_token":"cut off in the mid`:                                                      `{"access_token":"#`,
		`{"name":"password","value":"hunter2"}`:                                                    `{"name":"password","value":"#"}`,
		`{"token":{"value":"abc","type":"x"}}`:                                                     `{"token":{"value":"#","type":"x"}}`,
		`{"Authorization":["Bearer abc"],"Accept":["*/*"]}`:                                        `{"Authorization":["Bearer #"],"Accept":["*/*"]}`,
		`<input type="hidden" name="csrf_token" value="abc">`:                                      `<input type="hidden" name="csrf_token" value="#">`,
		`<input value="abc" name="csrf_token">`:                                                    `<input value="#" name="csrf_token">`,
		`<meta name="csrf-token" content="abc">`:                                                   `<meta name="csrf-token" content="#">`,
		"<ns:Password Type=\"x\">hunter2</ns:Password>":                                            "<ns:Password Type=\"x\">#</ns:Password>",
		"GET / HTTP/1.1\r\nHost: x.test\r\nCookie: sid=abc; lang=en\r\nX-Api-Key: k1\r\n\r\n":      "GET / HTTP/1.1\r\nHost: x.test\r\nCookie: sid=#; lang=#\r\nX-Api-Key: #\r\n\r\n",
		"Set-Cookie: sid=abc; Path=/; HttpOnly\r\nVary: *":                                         "Set-Cookie: sid=#; Path=/; HttpOnly\r\nVary: *",
		`curl -H "Authorization: Basic YWw6aHVudGVyMg==" x`:                                        `curl -H "Authorization: Basic #" x`,
		`"GET /\r\nX-Auth-Token: abc\r\nHost: x"`:                                                  `"GET /\r\nX-Auth-Token: #\r\nHost: x"`,
		"------x\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\nhunter2\r\n------x--": "------x\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\n#\r\n------x--",
		"https://al:hunter2@x.test/":                                                               "https://al:%5B#%5D@x.test/",
		`{"code":"123456"}`:                                                                        `{"code":"#"}`,
	} {
		got := r.text(in)
		got = regexp.MustCompile(`REDACTED-[0-9a-f]{10}`).ReplaceAllString(reMark.ReplaceAllString(got, "#"), "#")
		if got != want {
			t.Errorf("\n in   %s\n got  %s\n want %s", in, got, want)
		}
	}
}

func TestExportTextLeavesEverythingElseAlone(t *testing.T) {
	r := testRedactor(t)
	for _, s := range []string{
		`{"token_type":"Bearer","expires_in":3600,"max_tokens":4096,"code":404,"password_required":true}`,
		`{"nextPageToken":"abc123def456ghi","keyboard":"qwerty","bypass":"header"}`,
		`{"password":null,"token":"","secret":false}`,
		"GET /items?page=2&sort=name HTTP/1.1\r\nHost: x.test\r\nAccept: */*\r\n\r\n",
		"Authorization: Bearer {{af:access_token}}\r\nCookie: sid={{af:sid}}",
		"username=al&password={{af:pw|url}}&token=FUZZ",
		"function f(){return e.password===t.password}",
		`login({password:t,username:n})`,
		`\x89504e470d0a1a0a`,
		"https://x.test/?code=en&country_code=NL&status_code=200",
	} {
		if got := r.text(s); got != s {
			t.Errorf("changed\n %s\nto\n %s", s, got)
		}
	}
}

func TestExportHidesKnownSecretsInEveryForm(t *testing.T) {
	r := testRedactor(t)
	secret := `p@ss "w&rd/9<é`
	r.addKnown(secret, true)
	r.addKnown("alicepw", true)
	r.addKnown("s%3Aabc123def.456", false)
	r.known.ready()
	jsonForm, _ := json.Marshal(secret)
	twice, _ := json.Marshal(string(jsonForm))
	for name, s := range map[string]string{
		"plain":          "x " + secret + " y",
		"form":           "q=" + url.QueryEscape(secret) + "&a=1",
		"path":           "/u/" + url.PathEscape(secret) + "/x",
		"lower hex":      "q=" + strings.ToLower(url.QueryEscape(secret)),
		"form in a form": "u=" + url.QueryEscape("q="+url.QueryEscape(secret)),
		"JSON":           `{"note":` + string(jsonForm) + `}`,
		"JSON in JSON":   `{"note":` + string(twice) + `}`,
		"HTML":           `<b>p@ss &#34;w&amp;rd/9&lt;é</b>`,
		"bytea":          `\x` + hex.EncodeToString([]byte("x "+secret+" y")),
		"decoded cookie": "sid is s:abc123def.456",
	} {
		got := r.text(s)
		if body, ok := byteaText(got); ok {
			got = body
		}
		if !strings.Contains(got, redactedMarkPrefix) || strings.Contains(got, "rd") || strings.Contains(got, "123def") {
			t.Errorf("%s: %s became %s", name, s, got)
		}
	}
	for in, hidden := range map[string]bool{
		"hello alicepw.": true, "a%3Dalicepw%26": true, `"\nalicepw\n"`: true, "x_alicepw": true,
		"malicepws": false, "alicepw2": false,
	} {
		if got := r.text(in); (got != in) != hidden {
			t.Errorf("%q became %q", in, got)
		}
	}
}

// Two tokens must not turn into the same text: rows that are unique because of them could then not
// be imported. The same token must read the same everywhere, or rows would lose each other.
func TestExportMarksKeepSecretsApart(t *testing.T) {
	r := testRedactor(t)
	a, b := r.text("/cb?token=one"), r.text("/cb?token=two")
	if a == b || a != r.text("/cb?token=one") {
		t.Errorf("marks: %s, %s", a, b)
	}
	if again := testRedactor(t).text("/cb?token=one"); again == a {
		t.Error("the mark is the same in two exports, so it can be used to check guesses")
	}
}

func TestOrdinaryCookieValuesAreNotSearchedFor(t *testing.T) {
	r := testRedactor(t)
	for _, v := range []string{"en-US", "completed", "app1.example.com", "https://app.example.com/", "2026-12-27T10:00:00Z",
		"America/New_York", "1766812345678", "al1@example.com", "/items/12345", "password"} {
		r.addKnown(v, false)
	}
	if len(r.known.byPrefix) != 0 {
		t.Errorf("added %v", r.known.seen)
	}
	r.addKnown("k3y9f8a7b6c5", false)
	if len(r.known.byPrefix) == 0 {
		t.Error("a session cookie was not added")
	}
}

// A form field can have two keys that name it. The one that surely names a secret decides, whatever
// the order of the keys is.
func TestTheSurerOfTwoFieldNamesDecides(t *testing.T) {
	for _, in := range []string{
		`{"id":"session","name":"password","value":"hunter2"}`,
		`{"name":"password","id":"session","value":"hunter2"}`,
		`{"value":"hunter2","name":"password","id":"session"}`,
	} {
		if got := testRedactor(t).text(in); strings.Contains(got, "hunter2") {
			t.Errorf("as text: %s", got)
		}
		// Go visits the keys of a map in a random order, so one try proves nothing.
		for i := 0; i < 50; i++ {
			var v interface{}
			if err := json.Unmarshal([]byte(in), &v); err != nil {
				t.Fatal(err)
			}
			if out, _ := json.Marshal(testRedactor(t).value(v)); strings.Contains(string(out), "hunter2") {
				t.Fatalf("as a value, try %d: %s", i, out)
			}
		}
	}
}
