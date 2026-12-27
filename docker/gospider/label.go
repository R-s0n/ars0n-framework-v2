package core

import (
	"net/http"
	"net/url"
	"strings"

	"github.com/gocolly/colly/v2"
)

// labelRequests puts the headers and User-Agent from the command line on the requests GoSpider sends
// without them: JavaScript files, and robots.txt and the sitemaps, which use Go's default client. That
// client also asks the archive services, and those never get them.
func labelRequests(site *url.URL, scripts *colly.Collector, headers []string, userAgent string) {
	named := [][2]string{}
	for _, header := range headers {
		if name, value, ok := strings.Cut(header, ":"); ok {
			named = append(named, [2]string{strings.TrimSpace(name), strings.TrimSpace(value)})
		}
	}
	scripts.OnRequest(func(r *colly.Request) {
		for _, header := range named {
			r.Headers.Set(header[0], header[1])
		}
	})
	if ua := strings.ToLower(userAgent); ua != "web" && ua != "mobi" {
		named = append(named, [2]string{"User-Agent", userAgent})
	}
	http.DefaultClient.Transport = labelledTransport{host: site.Hostname(), headers: named}
}

type labelledTransport struct {
	host    string
	headers [][2]string
}

func (t labelledTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	if strings.EqualFold(r.URL.Hostname(), t.host) {
		r = r.Clone(r.Context())
		for _, header := range t.headers {
			r.Header.Set(header[0], header[1])
		}
	}
	return http.DefaultTransport.RoundTrip(r)
}
