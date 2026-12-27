package utils

import "testing"

func TestScannedPageOf(t *testing.T) {
	pages := []string{"http://app.example.com:80", "https://app.example.com", "https://shop.example.com:8443/start"}
	for _, c := range []struct{ name, url, matched, want string }{
		{"a match on a sub page belongs to the page that was scanned", "http://app.example.com:80", "http://app.example.com:80/graphql", pages[0]},
		{"without the input address the server decides", "", "http://app.example.com/graphql", pages[0]},
		{"a host and port without a scheme", "", "app.example.com:443", pages[1]},
		{"a bare host is the https server", "", "app.example.com", pages[1]},
		{"another port is another server", "", "https://shop.example.com:8443/login", pages[2]},
		{"a server that was not scanned", "https://cdn.example.net", "https://cdn.example.net/app.js", ""},
	} {
		got := scannedPageOf(map[string]interface{}{"url": c.url, "matched-at": c.matched}, pages)
		if got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
}
