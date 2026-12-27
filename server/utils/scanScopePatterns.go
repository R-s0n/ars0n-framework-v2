package utils

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// The scope boundary written in the two other languages it has to be spoken in: SQL, for the queries
// that pick work, and URL patterns, for the crawlers that open their own connections.
//
// ScanScope.AllowsURL stays the authority. Where a rule cannot be expressed exactly, the SQL is allowed
// to let too much through, because every row is still asked about one at a time, and the crawler
// patterns say so, because nothing asks about a crawler's requests one at a time.

// effectiveRules is the boundary as one list of rules, whether an operator wrote them or they come
// from the target's own host, its domains and the hosts seen while browsing it.
func (s *ScanScope) effectiveRules() []ScopeRule {
	if len(s.rules) > 0 {
		return s.rules
	}
	var out []ScopeRule
	if s.primary != "" {
		out = append(out, ScopeRule{Effect: EffectAllow, Kind: KindHost, Value: s.primary, Enabled: true})
	}
	for d := range s.domains {
		out = append(out, ScopeRule{Effect: EffectAllow, Kind: KindSubtree, Value: d, Enabled: true})
	}
	for d := range s.extra {
		out = append(out, ScopeRule{Effect: EffectAllow, Kind: KindSubtree, Value: d, Enabled: true})
	}
	return out
}

func scopeSQLLiteral(v string) string { return "'" + strings.ReplaceAll(v, "'", "''") + "'" }

func scopeSQLSubdomains(column, domain string) string {
	like := strings.NewReplacer(`\`, `\\`, "_", `\_`, "%", `\%`, "'", "''").Replace(domain)
	return fmt.Sprintf("lower(%s) LIKE '%%.%s'", column, like)
}

func scopeSQLSubtree(column, domain string) string {
	return fmt.Sprintf("(lower(%s) = %s OR %s)", column, scopeSQLLiteral(domain),
		scopeSQLSubdomains(column, domain))
}

// scopeRuleSQL renders one rule. The second value is false when SQL cannot say it, which means "matches
// something this expression does not describe".
func scopeRuleSQL(r ScopeRule, column string) (string, bool) {
	var cond string
	switch r.Kind {
	case KindHost:
		cond = fmt.Sprintf("lower(%s) = %s", column, scopeSQLLiteral(r.Value))
	case KindSubtree:
		cond = scopeSQLSubtree(column, r.Value)
	case KindSubdomains:
		cond = scopeSQLSubdomains(column, r.Value)
	case KindContains:
		// A contains rule never matches an address, however its digits read.
		cond = fmt.Sprintf("(strpos(lower(%s), %s) > 0 AND %s !~ '^[0-9.]+$')", column,
			scopeSQLLiteral(r.Value), column)
	default:
		return "", false
	}
	if r.Within != "" {
		cond = "(" + cond + " AND " + scopeSQLSubtree(column, r.Within) + ")"
	}
	return cond, true
}

// InScopeHostSQL is the predicate that keeps out-of-scope rows out of a work queue.
//
// It is a fragment rather than a helper call so the queue and the counts that describe it cannot
// disagree, which is the same reason InvestigationEligibility is a const. The column holds a host with
// no port, so a rule about one port, and a regex rule, can only widen the answer here: anything that
// hands the selected URLs to a tool still has to ask AllowsURL about each of them.
func (s *ScanScope) InScopeHostSQL(column string) string {
	if s == nil {
		return "TRUE"
	}
	if s.refuseAll {
		return "FALSE"
	}
	var allows, denies []string
	for _, r := range s.effectiveRules() {
		if !r.Enabled || r.Effect == EffectAuth {
			continue
		}
		cond, ok := scopeRuleSQL(r, column)
		if r.Effect == EffectDeny {
			if ok && r.Port == 0 {
				denies = append(denies, cond)
			}
			continue
		}
		if !ok {
			cond = "TRUE"
		}
		allows = append(allows, cond)
	}
	if len(allows) == 0 {
		return "FALSE"
	}
	out := "(" + strings.Join(allows, " OR ") + ")"
	if len(denies) > 0 {
		out = "(" + out + " AND NOT (" + strings.Join(denies, " OR ") + "))"
	}
	return out
}

const scopeHostChars = `[^/?#@:]`

func scopePortPattern(port int) string {
	if port == 0 {
		return `(?::[0-9]+)?`
	}
	return ":" + strconv.Itoa(port)
}

// scopeRuleHostPattern renders one rule as a pattern over host and port. The second value is false when
// the pattern matches more, or less, than the rule does.
func scopeRuleHostPattern(r ScopeRule) (string, bool) {
	value, exact := regexp.QuoteMeta(r.Value), r.Within == "" && r.Port == 0
	switch r.Kind {
	case KindHost:
		if strings.Contains(r.Value, ":") {
			value = `\[` + value + `\]`
		}
	case KindSubtree:
		value = `(?:` + scopeHostChars + `+\.)?` + value
	case KindSubdomains:
		value = scopeHostChars + `+\.` + value
	case KindContains:
		// A contains rule never matches an address, which a pattern made of digits and dots would.
		exact = exact && strings.ContainsAny(r.Value, "abcdefghijklmnopqrstuvwxyz")
		value = scopeHostChars + `*` + value + scopeHostChars + `*`
	default:
		value, exact = `(?:`+StripRegexAnchors(r.Value)+`)`, false
	}
	return value + scopePortPattern(r.Port), exact
}

func scopeURLPattern(hosts []string) string {
	return `(?i)^[a-z]+://(?:[^/?#@]*@)?(?:` + strings.Join(hosts, "|") + `)(?:[/?#]|$)`
}

// URLPatterns is the boundary for a tool that takes URL regexes. allow matches what may be requested,
// deny what may not, and deny wins; either is empty when there is nothing to say. exact is false when a
// rule could not be written as a pattern: the caller must then keep the tool on a host that AllowsURL
// has already admitted.
func (s *ScanScope) URLPatterns() (allow, deny string, exact bool) {
	if s == nil {
		return "", "", true
	}
	if s.refuseAll {
		return "", "", false
	}
	exact = true
	var allows, denies []string
	for _, r := range s.effectiveRules() {
		if !r.Enabled || r.Effect == EffectAuth {
			continue
		}
		pattern, ok := scopeRuleHostPattern(r)
		exact = exact && ok
		if r.Effect == EffectDeny {
			denies = append(denies, pattern)
		} else {
			allows = append(allows, pattern)
		}
	}
	if len(denies) > 0 {
		deny = scopeURLPattern(denies)
	}
	if len(allows) == 0 {
		return "", deny, false
	}
	return scopeURLPattern(allows), deny, exact
}

// HostURLPattern matches the URLs of one host, on any port.
func HostURLPattern(host string) string {
	pattern, _ := scopeRuleHostPattern(ScopeRule{Kind: KindHost, Value: strings.ToLower(host)})
	return scopeURLPattern([]string{pattern})
}

// HasAuthoredRules reports whether the operator wrote the boundary by hand.
func (s *ScanScope) HasAuthoredRules() bool { return s != nil && len(s.rules) > 0 }
