package utils

import (
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
)

// The option texts are read by people in the Configure windows, the docs and the assistant. Notes
// for developers belong in a code comment, so words that only make sense to a developer fail here.
var catalogueBannedText = []*regexp.Regexp{
	regexp.MustCompile(`(?i)not implemented|\bdefects?\b|\bmeasured not\b|\bshipping\b|\bTODO\b|\bFIXME\b`),
	// In capitals only: trufflehog itself calls a secret "unverified".
	regexp.MustCompile(`\bUNVERIFIED\b|\bMEASURED\b|\bNOT\b|\bNEVER\b|\bONLY\b|\bMUST\b|\bEVERY\b`),
	regexp.MustCompile(`(?i)\.go\b|\blines? \d+|would_add_args|company_tool_settings|wildcard_tool_settings`),
	regexp.MustCompile("[\u2012-\u2015]| -- "),
}

// explanationBannedText are words about our own code, for the texts that explain a result or a method.
var explanationBannedText = []*regexp.Regexp{
	regexp.MustCompile(`(?i)\b(this|each|every|stored|finding|probe) rows?\b|vector letter|reference (target|content|engagement)|\bpre-auth\b|\ban operator\b`),
	regexp.MustCompile(`[a-z]\((s|es|ies)\)| - `),
	regexp.MustCompile(`\b(FIRST|BEFORE|AFTER|SAME|DIFFERENT|REQUIRES|ALWAYS|CANNOT|NOTHING|UNKNOWN|SECOND|EITHER)\b`),
}

// catalogueQuotes are the parts of an explanation that show the output of a tool or a payload.
var catalogueQuotes = regexp.MustCompile(`"[^"]*"|IS NOT NULL`)

// catalogueCodeFields hold a name or a command and not a sentence.
var catalogueCodeFields = map[string]bool{
	"key": true, "kind": true, "flag": true, "provenance": true, "invocation": true, "binary": true,
	"container": true, "image": true, "delegates_to": true, "choices": true, "version": true,
}

func servedCatalogues() map[string]any {
	return map[string]any{
		"wildcard":        WildcardTools(),
		"company":         CompanyTools(),
		"vector":          VectorTools(),
		"section fields":  VectorSectionFields,
		"ffuf options":    FuzzOptionKeys,
		"ffuf meta":       FuzzOptionMetas,
		"ffuf groups":     FuzzOptionGroups,
		"ffuf own flags":  FuzzOwnedFlags,
		"investigate":     TriageSettingsVocabulary(),
		"vector sections": VectorCategories,
	}
}

// servedExplanations are the texts that people and the assistant read next to a result.
func servedExplanations() map[string]any {
	model := httptest.NewRecorder()
	GetAttackVectorModel(model, httptest.NewRequest("GET", "/attack-vector-model", nil))

	pointers := []string{}
	for rank := 0; rank <= 5; rank++ {
		pointers = append(pointers, pointerStrengthWhy(rank))
	}
	for class := range pointerClassLabels {
		_, reason := pointerNextTool(class, nil)
		pointers = append(pointers, reason, pointerClassLabel(class))
		pointers = append(pointers, pointerPossibleAttacks(class, true)...)
	}

	points := map[string]int{"query": 1}
	advice := [][]AdvisorFinding{
		adviseOnState(TargetState{}),
		adviseOnState(TargetState{FuzzRuns: 1, CrawlCaptures: 1, Endpoints: 1, Unreadable: []string{"fuzz_runs"}}),
		adviseOnState(TargetState{CrawlCaptures: 1, Vectors: 1, FragmentsObserved: 1, Mechanisms: 1, VectorsByPoint: points}),
		adviseOnState(TargetState{CrawlCaptures: 1, Vectors: 1, VectorScans: 2, UnverifiedScans: 1, VectorsByPoint: points}),
	}
	return map[string]any{
		"findings":            findingExplanations,
		"methodology":         methodologySteps,
		"target fit":          targetFitByClass,
		"attack vector model": json.RawMessage(model.Body.Bytes()),
		"pointers":            pointers,
		"advice":              advice,
	}
}

func walkCatalogueTexts(path string, value any, visit func(path, text string)) {
	switch v := value.(type) {
	case string:
		visit(path, v)
	case []any:
		for i, item := range v {
			walkCatalogueTexts(fmt.Sprintf("%s[%d]", path, i), item, visit)
		}
	case map[string]any:
		for key, item := range v {
			if !catalogueCodeFields[key] {
				walkCatalogueTexts(path+"."+key, item, visit)
			}
		}
	}
}

func TestCatalogueTexts(t *testing.T) {
	seen := 0
	catalogues, explanations := servedCatalogues(), servedExplanations()
	for name, texts := range explanations {
		catalogues[name] = texts
	}
	for name, catalogue := range catalogues {
		banned := catalogueBannedText
		_, explains := explanations[name]
		if explains {
			banned = append(append([]*regexp.Regexp{}, banned...), explanationBannedText...)
		}
		raw, err := json.Marshal(catalogue)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		var value any
		if err := json.Unmarshal(raw, &value); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		walkCatalogueTexts(name, value, func(path, text string) {
			seen++
			if strings.Contains(text, "  ") {
				t.Errorf("%s has two spaces in a row: %q", path, text)
			}
			if explains {
				text = catalogueQuotes.ReplaceAllString(text, "")
			}
			for _, pattern := range banned {
				if hit := pattern.FindString(text); hit != "" {
					t.Errorf("%s says %q: %s", path, hit, text)
				}
			}
		})
	}
	for _, class := range TriageClassVocabulary() {
		for point, why := range class.Unreachable {
			if len(why) > 120 {
				t.Errorf("%s in %s: write a short reason in triageUnreachableText: %s", class.Key, point, why)
			}
		}
	}
	// Guards against a renamed field that would leave nothing to check.
	if seen < 2200 {
		t.Errorf("only %d texts were checked", seen)
	}
}

// An option needs a name in plain words, and a visible one has to say more than its name.
func TestCatalogueLabels(t *testing.T) {
	check := func(id, label string) {
		if strings.TrimSpace(label) == "" {
			t.Errorf("%s has no label", id)
		}
		if strings.HasSuffix(label, ".") {
			t.Errorf("%s: a label is not a sentence: %q", id, label)
		}
	}
	for _, tool := range WildcardTools() {
		for key, option := range tool.Options {
			check(tool.Key+"."+key, option.Label)
		}
	}
	for _, tool := range CompanyTools() {
		for key, option := range tool.Options {
			check(tool.Key+"."+key, option.Label)
		}
	}
	for _, tool := range VectorTools() {
		for key, option := range tool.Options {
			check(tool.Key+"."+key, option.Label)
		}
	}
	for key, meta := range FuzzOptionMetas {
		check("ffuf."+key, meta.Label)
	}
}

// A tool whose options are all hidden shows no Configure button, so this has to be on purpose.
func TestToolsWithoutSettings(t *testing.T) {
	want := map[string]bool{"assetfinder": true, "sublist3r": true}
	got := map[string]bool{}
	for _, tool := range WildcardTools() {
		// httpx has its own settings window.
		if tool.VisibleOptionCount() == 0 && tool.DelegatesTo == "" {
			got[tool.Key] = true
		}
	}
	for _, tool := range CompanyTools() {
		if tool.VisibleOptionCount() == 0 {
			got[tool.Key] = true
		}
	}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("tools without settings: %v, want %v", got, want)
	}
}
