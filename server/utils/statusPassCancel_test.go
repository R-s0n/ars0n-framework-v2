package utils

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync/atomic"
	"testing"
	"time"
)

// The status pass runs in the API after the tool has exited, so killing the tool does not stop it.
// A cancelled crawl used to keep requesting every link it had found.

func statusPassTarget(t *testing.T, onHit func(n int64)) (urls []string, host string, hits *atomic.Int64) {
	t.Helper()
	hits = &atomic.Int64{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if n := hits.Add(1); onHit != nil {
			onHit(n)
		}
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(srv.Close)
	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 20; i++ {
		urls = append(urls, fmt.Sprintf("%s/p/%d?id=%d", srv.URL, i, i))
	}
	return urls, extractDomain(u.String()), hits
}

func TestStatusPassSendsNothingAfterCancel(t *testing.T) {
	urls, host, hits := statusPassTarget(t, nil)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	endpoints, err := processURLsWithParameters(ctx, urls, host, "scan", "gospider", "")
	if err != nil {
		t.Fatal(err)
	}
	if n := hits.Load(); n != 0 {
		t.Errorf("a cancelled scan sent %d request(s) to the target, want 0", n)
	}
	if len(endpoints) != len(urls) {
		t.Errorf("kept %d endpoints, want all %d links found before the cancel", len(endpoints), len(urls))
	}
}

func TestStatusPassStopsWhenCancelledHalfway(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	urls, host, hits := statusPassTarget(t, func(n int64) {
		if n == 3 {
			cancel()
		}
	})

	started := time.Now()
	endpoints, err := processURLsWithParameters(ctx, urls, host, "scan", "gospider", "")
	if err != nil {
		t.Fatal(err)
	}
	if n := hits.Load(); n != 3 {
		t.Errorf("sent %d requests, want the pass to stop at the 3rd", n)
	}
	if len(endpoints) != len(urls) {
		t.Errorf("kept %d endpoints, want %d", len(endpoints), len(urls))
	}
	if d := time.Since(started); d > 5*time.Second {
		t.Errorf("took %s to stop", d)
	}
}

func TestStatusPassStillReadsEveryStatus(t *testing.T) {
	urls, host, hits := statusPassTarget(t, nil)
	endpoints, err := processURLsWithParameters(context.Background(), urls, host, "scan", "gospider", "")
	if err != nil {
		t.Fatal(err)
	}
	if n := hits.Load(); n != int64(len(urls)) {
		t.Errorf("sent %d requests, want %d", n, len(urls))
	}
	for _, e := range endpoints {
		if e.StatusCode != http.StatusOK {
			t.Fatalf("%s has status %d, want 200", e.URL, e.StatusCode)
		}
	}
}
