package utils

import (
	"strings"
	"testing"
)

func TestBuiltinLessonStepsMatchClientCatalogBidirectional(t *testing.T) {
	ResetClientCatalogCacheForTests()
	cat, err := LoadClientCatalog()
	if err != nil {
		t.Fatalf("LoadClientCatalog: %v", err)
	}
	if len(cat.Workflows) != 3 {
		t.Fatalf("expected 3 workflows in client-catalog.json, got %d", len(cat.Workflows))
	}

	catalogSections := map[string]CatalogSection{}
	for _, wf := range cat.Workflows {
		wfKey := strings.ToLower(strings.TrimSpace(wf.Workflow))
		for _, sec := range wf.Sections {
			secKey := wfKey + "/" + sec.ID
			catalogSections[secKey] = sec
			if !ValidLessonCategory(sec.Category) {
				t.Errorf("catalog section %q has invalid or missing category %q", secKey, sec.Category)
			}
			for _, extra := range sec.Also {
				if !ValidLessonCategory(extra) {
					t.Errorf("catalog section %q has invalid also category %q", secKey, extra)
				}
			}
			_, isNested := BuiltinNestedSections[secKey]
			steps, hasSteps := BuiltinLessonSteps[secKey]
			if sec.Kind == "workflow" {
				if !isNested {
					t.Errorf("catalog workflow section %q is missing from BuiltinNestedSections", secKey)
				}
				if hasSteps {
					t.Errorf("nested workflow section %q must not also appear in BuiltinLessonSteps", secKey)
				}
			} else {
				if isNested {
					t.Errorf("non-workflow section %q must not appear in BuiltinNestedSections", secKey)
				}
				if !hasSteps || len(steps) == 0 {
					t.Errorf("catalog section %q has no steps in BuiltinLessonSteps", secKey)
				}
			}
		}
	}

	// Reverse check: every entry in BuiltinNestedSections and BuiltinLessonSteps must exist in catalog.
	for secKey := range BuiltinNestedSections {
		if _, ok := catalogSections[secKey]; !ok {
			t.Errorf("BuiltinNestedSections entry %q does not exist in client-catalog.json", secKey)
		}
	}
	seenStepKeys := map[string]bool{}
	for secKey, steps := range BuiltinLessonSteps {
		if _, ok := catalogSections[secKey]; !ok {
			t.Errorf("BuiltinLessonSteps section %q does not exist in client-catalog.json", secKey)
		}
		for _, st := range steps {
			if st.Key == "" {
				t.Errorf("section %q has step with empty key", secKey)
			}
			if seenStepKeys[st.Key] {
				t.Errorf("duplicate step key %q", st.Key)
			}
			seenStepKeys[st.Key] = true
			if st.Type != "scan" && st.Type != "auto" && st.Type != "hand" {
				t.Errorf("step %q has invalid type %q", st.Key, st.Type)
			}
			if st.Workflow+"/"+st.Section != secKey {
				t.Errorf("step %q workflow/section %s/%s does not match map key %s", st.Key, st.Workflow, st.Section, secKey)
			}
			for _, kind := range st.ScanKinds {
				if _, ok := ScanKindByKey(kind); !ok {
					t.Errorf("step %q references unknown ScanKind %q", st.Key, kind)
				}
			}
		}
	}

	// Every placement in client-catalog.json (except overview shortcuts, pipeline containers, and
	// the authorization list wrapper which expands to 4 explicit hand steps) must exist as a step.
	for _, p := range cat.Placements {
		if p.Section == "overview" || p.Kind == "pipeline" || p.Tool == nil {
			continue
		}
		if p.ID == "url/authorization/authorization" {
			if len(BuiltinLessonSteps["url/authorization"]) != 4 {
				t.Errorf("url/authorization should have 4 hand steps, got %d", len(BuiltinLessonSteps["url/authorization"]))
			}
			continue
		}
		if _, ok := LookupLessonStep(p.ID); !ok {
			t.Errorf("catalog placement %q (tool=%q, kind=%q) has no matching step in BuiltinLessonSteps", p.ID, *p.Tool, p.Kind)
		}
	}

	// Every attack tool in client-catalog.json must have a matching vector step, and vice versa.
	catalogAttackKeys := map[string]bool{}
	for _, at := range cat.AttackTools {
		stepKey := "url/" + at.Section + "/" + at.Key
		catalogAttackKeys[stepKey] = true
		sd, ok := LookupLessonStep(stepKey)
		if !ok {
			t.Errorf("catalog attack tool %q (%s) missing from BuiltinLessonSteps", at.Key, stepKey)
			continue
		}
		if sd.VectorTool != at.Key || sd.VectorCategory != at.Section {
			t.Errorf("step %q vector metadata (%s/%s) does not match catalog (%s/%s)",
				stepKey, sd.VectorCategory, sd.VectorTool, at.Section, at.Key)
		}
		if _, ok := VectorToolByKey(at.Key); !ok {
			t.Errorf("catalog attack tool %q is not registered in VectorTools()", at.Key)
		}
	}
	for _, steps := range BuiltinLessonSteps {
		for _, sd := range steps {
			if sd.VectorTool != "" && !catalogAttackKeys[sd.Key] {
				t.Errorf("vector step %q is not listed in client-catalog.json attack_tools", sd.Key)
			}
		}
	}
}

func TestRoundProgressPercentBoundaries(t *testing.T) {
	cases := []struct {
		name     string
		raw      float64
		allDone  bool
		noneDone bool
		want     int
	}{
		{"all done", 100.0, true, false, 100},
		{"none done", 0.0, false, true, 0},
		{"tiny progress never rounds to 0", 0.2, false, false, 1},
		{"microscopic progress never rounds to 0", 0.001, false, false, 1},
		{"almost done never rounds to 100", 99.6, false, false, 99},
		{"99.99 never rounds to 100", 99.99, false, false, 99},
		{"halfway", 50.0, false, false, 50},
		{"round up normal", 33.6, false, false, 34},
		{"round down normal", 33.3, false, false, 33},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := RoundProgressPercent(tc.raw, tc.allDone, tc.noneDone)
			if got != tc.want {
				t.Errorf("RoundProgressPercent(%v, all=%v, none=%v) = %d, want %d",
					tc.raw, tc.allDone, tc.noneDone, got, tc.want)
			}
		})
	}
}

func TestMarkItemHashHandlesLongMultibyteItems(t *testing.T) {
	if got := MarkItemHash(""); got != "" {
		t.Fatalf("empty item hash = %q, want empty", got)
	}
	longItem := "https://northwind.example/" + strings.Repeat("é", 600)
	h := MarkItemHash(longItem)
	if len(h) != 64 {
		t.Fatalf("expected 64-char sha256 hex hash, got len=%d (%q)", len(h), h)
	}
	if h != MarkItemHash(longItem) {
		t.Fatal("MarkItemHash must be deterministic")
	}
}
