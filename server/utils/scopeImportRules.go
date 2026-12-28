package utils

// What a program puts out of scope, turned into the rules that keep it out. Nothing is stored here: the
// import shows these rules first and saves them with the targets.

import (
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strings"
)

type importTarget struct {
	Type        string `json:"type"`
	ScopeTarget string `json:"scope_target"`

	stored string // the name it gets in the target list
	host   string
	scope  *ScanScope
}

type importRule struct {
	Type        string `json:"type"`
	ScopeTarget string `json:"scope_target"` // as it was asked
	StoredAs    string `json:"stored_as"`    // as the target list spells it
	Typed       string `json:"typed"`
	Effect      string `json:"effect"`
}

type importEntry struct {
	Entry string       `json:"entry"`
	Rules []importRule `json:"rules"`
	// What the rules leave open, for a person to look after.
	Problem string `json:"problem,omitempty"`
}

// ScopeRulesFromImport handles POST /scope-rules/from-import.
func ScopeRulesFromImport(w http.ResponseWriter, r *http.Request) {
	var payload struct {
		Targets    []importTarget `json:"targets"`
		OutOfScope []string       `json:"out_of_scope"`
	}
	if json.NewDecoder(r.Body).Decode(&payload) != nil {
		http.Error(w, "Invalid request body", http.StatusBadRequest)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"entries": rulesFromImport(payload.Targets, payload.OutOfScope),
	})
}

func rulesFromImport(targets []importTarget, outOfScope []string) []importEntry {
	known := make([]importTarget, 0, len(targets))
	for _, t := range targets {
		stored, err := NormalizeScopeTargetValue(t.Type, t.ScopeTarget)
		if err != nil {
			continue // it cannot be added either
		}
		t.stored = stored
		if t.Type == "Wildcard" {
			t.host = strings.TrimPrefix(stored, "*.")
		} else if at, ok := NormalizeAuthority(stored, ""); ok {
			t.host = at.Host
		}
		t.scope = scopeOfTarget(t.Type, t.host, nil)
		known = append(known, t)
	}

	entries := make([]importEntry, 0, len(outOfScope))
	for _, name := range outOfScope {
		entry := importEntry{Entry: name, Rules: []importRule{}}
		var problems []string
		parts := strings.FieldsFunc(name, func(r rune) bool { return r == ',' || r == ';' || r <= ' ' })
		if len(parts) == 0 {
			problems = append(problems, "It is empty.")
		}
		for _, part := range parts {
			rules, problem := rulesForExcluded(part, known)
			entry.Rules = append(entry.Rules, rules...)
			if problem != "" && !slices.Contains(problems, problem) {
				problems = append(problems, problem)
			}
		}
		entry.Problem = strings.Join(problems, " ")
		entries = append(entries, entry)
	}
	return entries
}

const notAHost = "It is not a host, so no rule can hold it."

// rulesForExcluded writes one excluded host, wildcard, address or URL as rules on the targets that would
// reach it.
func rulesForExcluded(text string, targets []importTarget) (rules []importRule, problem string) {
	authority, path, err := splitRuleAddress(strings.ToLower(text))
	if err != nil {
		return nil, "No rule can hold it: " + err.Error() + "."
	}
	if _, rest, found := strings.Cut(text, "://"); found {
		text = rest
	}
	if path != "" {
		_, path, _ = splitRuleAddress(text) // as written, because a path can be case sensitive
	}
	anyBelow := strings.HasPrefix(authority, "*.")
	name := strings.TrimPrefix(authority, "*.")

	// near says whether a host could come up on a target. A URL target covers only its own host, but its user
	// may open or allow others of the domain, and an excluded one has to stay out then too.
	near := func(t importTarget, host string) bool {
		return t.scope.ownBoundary(host) || t.Type == "URL" && hostWithinDomain(host, RegistrableDomain(t.host))
	}
	// reaches says whether a target gets near what the rule names.
	var rule ScopeRule
	reaches := func(t importTarget) bool { return true }
	if strings.Contains(name, "*") {
		pattern, domain := hostPattern(authority)
		rule, err = ParseScopeRule("!re:" + pattern)
		rule.Path = path
		if domain != "" {
			reaches = func(t importTarget) bool { return near(t, domain) }
		}
	} else {
		at, ok := NormalizeAuthority(name, "")
		if !ok || (!at.IsIP && !strings.Contains(at.Host, ".")) {
			return nil, notAHost
		}
		// A host stands for what is below it too, unless the program lists something there as in scope.
		spelling := "!"
		if at.IsIP || !anyBelow && slices.ContainsFunc(targets, func(t importTarget) bool {
			return t.host != at.Host && WithinDomain(t.host, at.Host) || t.Type == "Wildcard" && t.host == at.Host
		}) {
			spelling = "!="
		} else if anyBelow && slices.ContainsFunc(targets, func(t importTarget) bool {
			return t.Type != "Wildcard" && t.host == at.Host
		}) {
			spelling = "!*."
		}
		rule, err = ParseScopeRule(spelling + name + path)
		if !at.IsIP { // where an address belongs is not known before a scan
			reaches = func(t importTarget) bool { return near(t, at.Host) }
		}
	}
	if err != nil {
		return nil, "No rule can hold it: " + err.Error() + "."
	}

	for _, t := range targets {
		// The last one is any host below a Wildcard, or the address of a URL target.
		addresses := ownAddresses(t.Type, t.stored)
		own, ok := NormalizeAuthority(addresses[len(addresses)-1], "")
		if !ok {
			continue
		}
		if !rule.Matches(own) {
			if reaches(t) {
				rules = append(rules, importRule{t.Type, t.ScopeTarget, t.stored, CanonicalScopeText(rule), string(EffectDeny)})
			}
			continue
		}
		// The target is inside what is out of scope. A URL below *.example.com is in scope on its own, so
		// everything else of the domain is not.
		only, err := ParseScopeRule("=" + t.stored)
		same := t.host == name && strings.EqualFold(only.Path, rule.Path)
		if t.Type == "Wildcard" || same || err != nil {
			problem = fmt.Sprintf("%s is listed as in scope as well. Check in the program whether you may test it.", t.stored)
			continue
		}
		rules = append(rules, importRule{t.Type, t.ScopeTarget, t.stored, CanonicalScopeText(only), string(EffectAllow)})
	}
	return rules, problem
}

var reStars = regexp.MustCompile(`\*+`)

// hostPattern writes a host with a * in the middle as a regular expression, and says which domain every
// match is in. The domain is empty when the end of the name is open.
func hostPattern(host string) (pattern, domain string) {
	parts := reStars.Split(host, -1)
	if _, after, found := strings.Cut(parts[len(parts)-1], "."); found && IsValidHostname(after) {
		domain = after
	}
	for i := range parts {
		parts[i] = regexp.QuoteMeta(parts[i])
	}
	return strings.Join(parts, "[a-z0-9.-]*"), domain
}
