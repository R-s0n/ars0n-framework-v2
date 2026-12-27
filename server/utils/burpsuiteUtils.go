package utils

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

const (
	maxBurpPopulateURLs      = 500
	maxBurpPopulateBodyBytes = 2 << 20 // 2 MB cap per proxied response
	burpPopulateWorkers      = 10
)

// BurpsuitePopulateResult reports exact delivery outcomes instead of returning a silent nil.
type BurpsuitePopulateResult struct {
	Requested int      `json:"requested"`
	Attempted int      `json:"attempted"`
	Succeeded int      `json:"succeeded"`
	Failed    int      `json:"failed"`
	Skipped   int      `json:"skipped"`
	Truncated bool     `json:"truncated"`
	Errors    []string `json:"errors,omitempty"`
}

func PopulateBurpsuite(urls []string) error {
	_, err := PopulateBurpsuiteWithContext(context.Background(), urls)
	return err
}

func PopulateBurpsuiteWithContext(ctx context.Context, urls []string) (BurpsuitePopulateResult, error) {
	result := BurpsuitePopulateResult{Requested: len(urls)}
	if len(urls) == 0 {
		return result, fmt.Errorf("no URLs provided")
	}

	// Validate schemes and deduplicate / cap URL list before opening proxy connections.
	validURLs := make([]string, 0, len(urls))
	seen := make(map[string]bool, len(urls))
	for _, raw := range urls {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			result.Skipped++
			continue
		}
		parsed, err := url.Parse(trimmed)
		if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
			result.Skipped++
			if len(result.Errors) < 10 {
				result.Errors = append(result.Errors, fmt.Sprintf("invalid URL skipped: %s", trimmed))
			}
			continue
		}
		if seen[trimmed] {
			continue
		}
		seen[trimmed] = true
		if len(validURLs) >= maxBurpPopulateURLs {
			result.Truncated = true
			break
		}
		validURLs = append(validURLs, trimmed)
	}

	if len(validURLs) == 0 {
		return result, fmt.Errorf("no valid http/https URLs provided")
	}
	result.Attempted = len(validURLs)

	proxyIP, proxyPort := GetBurpSuiteProxySettings()
	if proxyIP == "127.0.0.1" || proxyIP == "localhost" || proxyIP == "::1" {
		proxyIP = "host.docker.internal"
		log.Printf("[INFO] Detected localhost proxy IP, using host.docker.internal to access host machine")
	}

	proxyURL, err := url.Parse(fmt.Sprintf("http://%s:%d", proxyIP, proxyPort))
	if err != nil {
		return result, fmt.Errorf("failed to parse proxy URL: %w", err)
	}

	transport := &http.Transport{
		Proxy:       http.ProxyURL(proxyURL),
		DialContext: TargetEgressDialContext(nil),
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: true,
		},
		MaxIdleConns:        100,
		MaxIdleConnsPerHost: 20,
		IdleConnTimeout:     30 * time.Second,
	}
	defer transport.CloseIdleConnections()

	client := &http.Client{
		Timeout:   20 * time.Second,
		Transport: transport,
		// Only what was asked for goes through the proxy. A redirect can lead out of scope.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}

	log.Printf("[INFO] Starting Burpsuite population for %d URLs through proxy %s:%d", len(validURLs), proxyIP, proxyPort)

	workers := burpPopulateWorkers
	if workers > len(validURLs) {
		workers = len(validURLs)
	}
	ch := make(chan string, len(validURLs))
	for _, u := range validURLs {
		ch <- u
	}
	close(ch)

	var mu sync.Mutex
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for urlStr := range ch {
				if ctx.Err() != nil {
					return
				}
				req, reqErr := http.NewRequestWithContext(ctx, http.MethodGet, urlStr, nil)
				if reqErr != nil {
					mu.Lock()
					result.Failed++
					if len(result.Errors) < 10 {
						result.Errors = append(result.Errors, fmt.Sprintf("%s: %v", urlStr, reqErr))
					}
					mu.Unlock()
					continue
				}
				req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36")

				resp, doErr := client.Do(req)
				if doErr != nil {
					mu.Lock()
					result.Failed++
					if len(result.Errors) < 10 {
						result.Errors = append(result.Errors, fmt.Sprintf("%s: %v", urlStr, doErr))
					}
					mu.Unlock()
					continue
				}
				_, readErr := io.Copy(io.Discard, io.LimitReader(resp.Body, maxBurpPopulateBodyBytes))
				_ = resp.Body.Close()

				mu.Lock()
				if readErr != nil {
					result.Failed++
					if len(result.Errors) < 10 {
						result.Errors = append(result.Errors, fmt.Sprintf("%s: read body: %v", urlStr, readErr))
					}
				} else {
					result.Succeeded++
				}
				mu.Unlock()
			}
		}()
	}
	wg.Wait()

	log.Printf("[INFO] Burpsuite population completed: %d succeeded, %d failed, %d skipped",
		result.Succeeded, result.Failed, result.Skipped)

	if ctx.Err() != nil {
		return result, ctx.Err()
	}
	if result.Succeeded == 0 && result.Failed > 0 {
		firstErr := ""
		if len(result.Errors) > 0 {
			firstErr = ": " + result.Errors[0]
		}
		return result, fmt.Errorf("all %d Burp proxy requests failed (verify Burp listener at %s:%d)%s",
			result.Failed, proxyIP, proxyPort, firstErr)
	}
	return result, nil
}
