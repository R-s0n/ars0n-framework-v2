package utils

import (
	"slices"
	"testing"
)

func TestMetadataLeavesOutSkippedWebServers(t *testing.T) {
	live := []string{"https://a.example.test", "https://b.example.test:8443"}
	if got := withoutSkippedURLs(slices.Clone(live), map[string]any{}); !slices.Equal(got, live) {
		t.Errorf("with nothing saved, got %v, want %v", got, live)
	}
	saved := map[string]any{"skipUrls": []any{"https://b.example.test:8443", "https://gone.example.test"}}
	if got := withoutSkippedURLs(slices.Clone(live), saved); !slices.Equal(got, live[:1]) {
		t.Errorf("got %v, want %v", got, live[:1])
	}
}

func TestMetadataRunOptions(t *testing.T) {
	defaults := metadataRunOptions{
		Screenshots: true, Tech: true, SSL: true,
		KatanaDepth: 2, KatanaTimeout: 30, KatanaConcurrency: 15,
	}
	if got := metadataRunOptionsFrom(map[string]any{}, nil); got != defaults {
		t.Errorf("with nothing saved, got %+v, want %+v", got, defaults)
	}

	// Auto scan names no steps, so it must run what the window saved.
	saved := map[string]any{"runKatana": true, "runScreenshots": false, "katanaDepth": float64(4)}
	want := defaults
	want.Katana, want.Screenshots, want.KatanaDepth = true, false, 4
	if got := metadataRunOptionsFrom(saved, nil); got != want {
		t.Errorf("with saved settings, got %+v, want %+v", got, want)
	}

	want.Katana, want.Ffuf = false, true
	if got := metadataRunOptionsFrom(saved, map[string]bool{"katana": false, "ffuf": true}); got != want {
		t.Errorf("the steps of the run itself must win, got %+v, want %+v", got, want)
	}
}
