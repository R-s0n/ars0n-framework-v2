package utils

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// burpTestProxy saves a proxy in the settings that answers for every host, and returns what it got.
func burpTestProxy(t *testing.T) *[]string {
	t.Helper()
	ctx := triageTestDB(t)
	// 127.0.0.1 would be turned into the name of the computer outside the container.
	listener, err := net.Listen("tcp", "127.0.0.2:0")
	if err != nil {
		t.Fatalf("this test needs 127.0.0.2 (on a Mac: sudo ifconfig lo0 alias 127.0.0.2): %v", err)
	}
	seen := &[]string{}
	var mu sync.Mutex
	proxy := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		defer mu.Unlock()
		*seen = append(*seen, r.Method+" "+r.RequestURI+" "+r.Header.Get("Content-Type")+" "+r.Header.Get("Cookie")+" "+string(body))
		switch r.URL.Host {
		case "down.example.test":
			w.WriteHeader(http.StatusBadGateway)
		case "moved.example.test":
			http.Redirect(w, r, "http://app.example.test/login", http.StatusFound)
		case "error.example.test":
			w.WriteHeader(http.StatusInternalServerError)
		}
	}))
	proxy.Listener.Close()
	proxy.Listener = listener
	proxy.Start()
	t.Cleanup(proxy.Close)

	ip, port := GetBurpSuiteProxySettings()
	if _, err := dbPool.Exec(ctx, `INSERT INTO user_settings (burp_proxy_ip) SELECT $1 WHERE NOT EXISTS (SELECT 1 FROM user_settings)`, ip); err != nil {
		t.Fatal(err)
	}
	save := `UPDATE user_settings SET burp_proxy_ip = $1, burp_proxy_port = $2`
	if _, err := dbPool.Exec(ctx, save, "127.0.0.2", listener.Addr().(*net.TCPAddr).Port); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = dbPool.Exec(ctx, save, ip, port) })
	return seen
}

// Burp answers 502 for a host that it cannot reach. That was counted as a success.
func TestBurpErrorPagesAreNotASuccess(t *testing.T) {
	seen := burpTestProxy(t)
	result, err := PopulateBurpsuiteWithContext(context.Background(), []string{
		"http://app.example.test/x?ids=1,2,3", "http://error.example.test/", "http://down.example.test/a",
	})
	if err != nil || result.Succeeded != 2 || result.Failed != 1 || len(result.Errors) != 1 ||
		!strings.HasPrefix(result.Errors[0], "http://down.example.test/a: answered 502") {
		t.Fatalf("got %+v, %v", result, err)
	}
	if !strings.Contains(strings.Join(*seen, "\n"), "GET http://app.example.test/x?ids=1,2,3 ") {
		t.Errorf("the URL did not go out as it was given: %q", *seen)
	}

	req, err := BurpRequest{Method: "post", URL: "http://down.example.test/a"}.Build(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if status, err := SendRequestToBurp(req); status != 502 || err == nil {
		t.Errorf("got %d, %v", status, err)
	}

	_, _ = dbPool.Exec(context.Background(), `UPDATE user_settings SET burp_proxy_port = 1`)
	result, _ = PopulateBurpsuiteWithContext(context.Background(), []string{"http://app.example.test/"})
	if len(result.Errors) != 1 || !strings.Contains(result.Errors[0], "Burp does not answer at 127.0.0.2:1.") {
		t.Errorf("a proxy that is off: %+v", result)
	}
}

func TestBurpRequestGoesOutAsItWasBuilt(t *testing.T) {
	seen := burpTestProxy(t)
	for raw, want := range map[string]string{
		`{"method":"post","url":"http://app.example.test/v1/a%2Fb?x=1&y=%20","headers":{"Content-Type":"application/x-www-form-urlencoded","Cookie":"a=1"},"body":"n=A+%26&x"}`: "POST http://app.example.test/v1/a%2Fb?x=1&y=%20 application/x-www-form-urlencoded a=1 n=A+%26&x",
		`{"method":"PUT","url":"http://app.example.test/v1","body":{"id":1234567890123456789}}`:                                                                                 `PUT http://app.example.test/v1 application/json  {"id":1234567890123456789}`,
		`{"method":"GET","url":"http://moved.example.test/"}`:                                                                                                                   "GET http://moved.example.test/   ",
	} {
		*seen = nil
		var in BurpRequest
		if err := json.Unmarshal([]byte(raw), &in); err != nil {
			t.Fatal(err)
		}
		req, err := in.Build(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if _, err := SendRequestToBurp(req); err != nil {
			t.Fatal(err)
		}
		if len(*seen) != 1 || (*seen)[0] != want {
			t.Errorf("Burp got %q, want only %q", *seen, want)
		}
	}

	for _, in := range []BurpRequest{{Method: "GET", URL: "https:///v2/pet"}, {Method: "GET", URL: "/pet"}, {URL: "http://a.example.test"}} {
		if _, err := in.Build(context.Background()); err == nil {
			t.Errorf("%+v was accepted", in)
		}
	}
}
