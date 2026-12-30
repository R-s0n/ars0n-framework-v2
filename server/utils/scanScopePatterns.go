package utils

import (
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// The scope boundary written in the two other languages it has to be spoken in: SQL, for the queries
// that pick work, and URL patterns, for the crawlers that open their own connections.
//
// ScanScope.AllowsURL stays the authority. Where a rule cannot be expressed exactly, the SQL is allowed
// to let too much through, because every row is still asked about one at a time, and the crawler
// patterns say so, because nothing asks about a crawler's requests one at a time.

// rulesByLevel is the boundary as rules, whether an operator wrote them or they come from the target's own
// host, its domains and the hosts seen while browsing it. An address is in scope when one rule of every
// allow list covers it and no deny does. allows[0] is the target's own list.
func (s *ScanScope) rulesByLevel() (allows [][]ScopeRule, denies []ScopeRule) {
	byLevel := map[int][]ScopeRule{}
	for _, r := range s.rules {
		switch {
		case !r.Enabled || r.Effect == EffectAuth:
		case r.Effect == EffectDeny:
			denies = append(denies, r)
		default:
			byLevel[r.Level] = append(byLevel[r.Level], r)
		}
	}
	if len(byLevel[0]) == 0 {
		byLevel[0] = s.ownBoundaryRules()
	}
	levels := slices.Sorted(maps.Keys(byLevel))
	for _, level := range levels {
		allows = append(allows, byLevel[level])
	}
	return allows, denies
}

func (s *ScanScope) hasOwnAllowRules() bool {
	return slices.ContainsFunc(s.rules, func(r ScopeRule) bool {
		return r.Enabled && r.Effect == EffectAllow && r.Level == 0
	})
}

func (s *ScanScope) ownBoundaryRules() []ScopeRule {
	if s.open {
		return []ScopeRule{{Effect: EffectAllow, Kind: KindAny, Value: "*", Enabled: true}}
	}
	var out []ScopeRule
	allow := func(kind ScopeKind, value string) {
		if value != "" {
			out = append(out, ScopeRule{Effect: EffectAllow, Kind: kind, Value: value, Enabled: true})
		}
	}
	allow(KindHost, s.primary)
	allow(KindHost, s.twin)
	for _, h := range s.others {
		allow(KindHost, h)
	}
	for _, d := range slices.Sorted(maps.Keys(s.domains)) {
		allow(KindSubtree, d)
	}
	for _, h := range slices.Sorted(maps.Keys(s.extra)) {
		allow(KindHost, h)
	}
	return out
}

func scopeSQLLiteral(v string) string { return "'" + strings.ReplaceAll(v, "'", "''") + "'" }

// scopeSQLHosts is true for these hosts. capture_host and InvestigationHostExpr cut an IPv6 address off at
// its first colon and leave "[".
func scopeSQLHosts(column string, hosts []string) string {
	var in []string
	for _, h := range hosts {
		in = append(in, scopeSQLLiteral(h))
		if strings.Contains(h, ":") && !slices.Contains(in, "'['") {
			in = append(in, "'['")
		}
	}
	if len(in) == 1 {
		return fmt.Sprintf("lower(%s) = %s", column, in[0])
	}
	return fmt.Sprintf("lower(%s) IN (%s)", column, strings.Join(in, ", "))
}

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
	case KindAny:
		cond = "TRUE"
	case KindHost:
		cond = scopeSQLHosts(column, []string{r.Value})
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
// disagree, which is the same reason InvestigationEligibility is a const. The column holds a host and
// nothing else, so a rule about one port or path, and a regex rule, can only widen the answer here:
// anything that hands the selected URLs to a tool still has to ask AllowsURL about each of them.
func (s *ScanScope) InScopeHostSQL(column string) string {
	if s == nil {
		return "TRUE"
	}
	if s.refuseAll {
		return "FALSE"
	}
	allows, denies := s.rulesByLevel()
	var all []string
	for _, level := range allows {
		var any, hosts []string
		for _, r := range level {
			if r.Kind == KindHost && r.Within == "" {
				hosts = append(hosts, r.Value)
				continue
			}
			cond, ok := scopeRuleSQL(r, column)
			if !ok {
				cond = "TRUE"
			}
			any = append(any, cond)
		}
		if len(hosts) > 0 {
			any = append(any, scopeSQLHosts(column, hosts))
		}
		if len(any) == 0 {
			return "FALSE"
		}
		all = append(all, "("+strings.Join(any, " OR ")+")")
	}
	for _, r := range denies {
		if cond, ok := scopeRuleSQL(r, column); ok && r.Port == 0 && r.Path == "" {
			all = append(all, "NOT "+cond)
		}
	}
	return "(" + strings.Join(all, " AND ") + ")"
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
	case KindAny:
		value = scopeHostChars + `+`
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

const scopeURLStart = `(?i)^[a-z]+://(?:[^/?#@]*@)?`

// scopeRulePattern renders one rule from the host to the end of what it is about.
func scopeRulePattern(r ScopeRule) (string, bool) {
	host, exact := scopeRuleHostPattern(r)
	if r.Path == "" {
		return host + `(?:[/?#]|$)`, exact
	}
	return host + scopePathPattern(r.Path, r.Effect == EffectAllow), exact
}

// scopePathPattern matches a path and everything below it, also behind doubled slashes. A crawler resolves
// dots before it asks, and an allow keeps its upper and lower case.
func scopePathPattern(path string, caseSensitive bool) string {
	path = strings.ReplaceAll(regexp.QuoteMeta(path), "/", "/+")
	if caseSensitive {
		path = `(?-i:` + path + `)`
	}
	return path + `(?:[/?#;]|$)`
}

func scopeURLPattern(rules []string) string {
	return scopeURLStart + `(?:` + strings.Join(rules, "|") + `)`
}

// URLPatterns is the boundary for a tool that takes URL regexes. allow matches what may be requested,
// deny what may not, and deny wins; either is empty when there is nothing to say. exact is false when a
// rule could not be written as a pattern: the caller must then keep the tool on a host that AllowsURL
// has already admitted, with HostURLPattern for what is allowed on it.
func (s *ScanScope) URLPatterns() (allow, deny string, exact bool) {
	if s == nil {
		return "", "", true
	}
	if s.refuseAll {
		return "", "", false
	}
	levels, denyRules := s.rulesByLevel()
	// Patterns can say "one of these" but not "one of these and one of those".
	exact = len(levels) == 1
	var allows, denies []string
	for _, r := range levels[0] {
		pattern, ok := scopeRulePattern(r)
		exact = exact && ok
		allows = append(allows, pattern)
	}
	for _, r := range denyRules {
		pattern, ok := scopeRulePattern(r)
		exact = exact && ok
		denies = append(denies, pattern)
	}
	if len(denies) > 0 {
		deny = scopeURLPattern(denies)
	}
	if len(allows) == 0 {
		return "", deny, false
	}
	return scopeURLPattern(allows), deny, exact
}

// HostURLPattern matches the URLs of one host, on any port, that the allow rules cover. It says nothing
// about what is denied.
func (s *ScanScope) HostURLPattern(host string) string {
	pattern, _ := scopeRuleHostPattern(ScopeRule{Kind: KindHost, Value: strings.ToLower(host)})
	paths, all := s.allowedPathsOn(host)
	if all || len(paths) == 0 {
		return scopeURLPattern([]string{pattern + `(?:[/?#]|$)`})
	}
	alternatives := make([]string, len(paths))
	for i, path := range paths {
		alternatives[i] = scopePathPattern(path, true)
	}
	return scopeURLPattern([]string{pattern + `(?:` + strings.Join(alternatives, "|") + `)`})
}

// allowedPathsOn lists the paths of a host that the allow rules open. all is true when they do not limit
// the host to paths.
func (s *ScanScope) allowedPathsOn(host string) (paths []string, all bool) {
	subject, ok := NormalizeAuthority(host, "")
	if s == nil || s.refuseAll || !ok {
		return nil, true
	}
	all = true
	levels, _ := s.rulesByLevel()
	for _, level := range levels {
		var here []string
		wholeHost := false
		for _, r := range level {
			path := r.Path
			r.Path, r.Port = "", 0
			if !r.Matches(subject) {
				continue
			}
			if path == "" {
				wholeHost = true
				break
			}
			here = append(here, path)
		}
		if wholeHost {
			continue
		}
		if all {
			paths, all = here, false
			continue
		}
		var both []string
		for _, a := range paths {
			for _, b := range here {
				if a == b || strings.HasPrefix(a, b+"/") {
					both = append(both, a)
				} else if strings.HasPrefix(b, a+"/") {
					both = append(both, b)
				}
			}
		}
		paths = both
	}
	return paths, all
}
