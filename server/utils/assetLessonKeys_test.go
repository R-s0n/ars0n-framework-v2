package utils

import (
	"strings"
	"testing"
)

// The marks "3 new" and the pop-up find their step by its key. A key that no lesson has shows nothing,
// and nothing fails either.
func TestAssetMappingUsesRealStepKeys(t *testing.T) {
	seen := 0
	for key := range BuiltinLessonSteps {
		wf, section, _ := strings.Cut(key, "/")
		if wf != "company" && wf != "wildcard" {
			continue
		}
		m := builtinLessonAssetMapping(wf, section)
		keys := []string{}
		for _, tool := range m.tools {
			if m.stepKeyByTool[tool] == "" {
				t.Errorf("%s: %s has no step", key, tool)
				continue
			}
			keys = append(keys, m.stepKeyByTool[tool])
		}
		if m.consolidateSK != "" {
			keys = append(keys, m.consolidateSK)
		}
		for _, k := range keys {
			seen++
			if _, ok := LookupLessonStep(k); !ok {
				t.Errorf("%s: no lesson has a step %q", key, k)
			}
		}
	}
	if seen < 20 {
		t.Errorf("only %d step keys looked at", seen)
	}
}
