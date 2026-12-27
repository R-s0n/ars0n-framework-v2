package utils

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// BurpRequest is one finished request for Burp Suite. The API populator builds it from an OpenAPI
// file in the browser, where the person sees it before it is sent.
type BurpRequest struct {
	Method  string            `json:"method"`
	URL     string            `json:"url"`
	Headers map[string]string `json:"headers"`
	// The body text. Anything other than a JSON string is sent as the JSON it is.
	Body json.RawMessage `json:"body"`
}

// Build checks the request and turns it into one that can be sent.
func (in BurpRequest) Build(ctx context.Context) (*http.Request, error) {
	target, err := url.Parse(strings.TrimSpace(in.URL))
	if err != nil || (target.Scheme != "http" && target.Scheme != "https") || target.Host == "" {
		return nil, errors.New("give the full URL, with http:// or https:// and the host")
	}
	if strings.TrimSpace(in.Method) == "" {
		return nil, errors.New("give the method, for example GET")
	}

	var body []byte
	asJSON, text := false, ""
	switch {
	case len(in.Body) == 0 || string(in.Body) == "null":
	case json.Unmarshal(in.Body, &text) == nil:
		body = []byte(text)
	default:
		body, asJSON = in.Body, true
	}

	req, err := http.NewRequestWithContext(ctx, strings.ToUpper(strings.TrimSpace(in.Method)), target.String(), bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", burpPopulateUserAgent)
	if asJSON {
		req.Header.Set("Content-Type", "application/json")
	}
	for name, value := range in.Headers {
		if strings.EqualFold(name, "Host") {
			req.Host = value
			continue
		}
		req.Header.Set(name, value)
	}
	return req, nil
}

// SendRequestToBurp sends one request through the saved Burp proxy and returns the status of the
// answer. Redirects are not followed, so nothing goes out that the person did not see.
func SendRequestToBurp(req *http.Request) (int, error) {
	proxyURL, shown := burpProxy()
	client := NewNoFollowClient(&http.Client{
		Timeout: 30 * time.Second,
		Transport: WrapTransportWithEgressGuard(&http.Transport{
			Proxy:             http.ProxyURL(proxyURL),
			TLSClientConfig:   &tls.Config{InsecureSkipVerify: true},
			DisableKeepAlives: true,
		}),
	})

	resp, err := client.Do(req)
	if err != nil {
		return 0, errors.New(burpFailure(err, shown))
	}
	defer resp.Body.Close()
	if _, err := io.Copy(io.Discard, io.LimitReader(resp.Body, maxBurpPopulateBodyBytes)); err != nil {
		return resp.StatusCode, errors.New(burpFailure(err, shown))
	}
	if problem := burpErrorPage(resp.StatusCode); problem != "" {
		return resp.StatusCode, errors.New(problem)
	}
	return resp.StatusCode, nil
}
