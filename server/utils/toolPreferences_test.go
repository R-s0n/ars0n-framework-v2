package utils

import "testing"

func TestAutoScanSequenceToolKeys(t *testing.T) {
	steps := autoScanSequence()
	if len(steps) != 19 {
		t.Fatalf("len(autoScanSequence()) = %d, want 19", len(steps))
	}
	want := map[string]string{
		"amass":              "amass",
		"sublist3r":          "sublist3r",
		"assetfinder":        "assetfinder",
		"gau":                "gau",
		"ctl":                "ctl",
		"subfinder":          "subfinder",
		"consolidate":        "",
		"httpx":              "",
		"shuffledns":         "shuffledns",
		"shuffledns_cewl":    "cewl",
		"consolidate_round2": "",
		"httpx_round2":       "",
		"gospider":           "gospider",
		"subdomainizer":      "subdomainizer",
		"consolidate_round3": "",
		"httpx_round3":       "",
		"nuclei-screenshot":  "",
		"metadata":           "metadata",
		"nuclei":             "nuclei",
	}
	for _, s := range steps {
		w, ok := want[s.Name]
		if !ok {
			t.Errorf("unexpected step %q in autoScanSequence", s.Name)
			continue
		}
		if s.ToolKey != w {
			t.Errorf("step %q ToolKey = %q, want %q", s.Name, s.ToolKey, w)
		}
	}
}
