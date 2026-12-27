package utils

import (
	"fmt"
	"strings"
)

// The scope boundary, applied to attack vectors.
//
// The attack tools run in their own containers and send their own requests, so ScanClient's boundary
// never sees them. A vector is therefore checked here: when its row is loaded, which decides
// eligibility for the scan, the card and the selection list alike, and again just before each
// command, so a rule added while a scan runs counts too.

// vectorScopeRefusal says why scope forbids sending anything at this vector, or "" when it may run.
func vectorScopeRefusal(scope *ScanScope, vector vectorRow) string {
	if scope == nil || vector.IsCanary {
		return ""
	}
	target := vector.EvidenceURL
	if vector.Domain != "" {
		target = vector.toInput().origin()
	}
	// A token need not come from a page, and jwt_tool sends its forgeries to an address of its own.
	if !vector.IsToken || target != "" {
		if why := scopeRefusalFor(scope, target, vector.Domain); why != "" {
			return why
		}
	}
	if vector.SentTo == "" {
		return ""
	}
	return scopeRefusalFor(scope, vector.SentTo, "")
}

func scopeRefusalFor(scope *ScanScope, target, domain string) string {
	// The whole authority and not only the host, because a rule can name a port.
	subject, ok := NormalizeAuthority(target, "")
	host := subject.Host
	if !ok {
		host = domain
	}

	why := "it is outside the scope boundary: " + scope.Describe()
	if len(scope.rules) > 0 && !scope.refuseAll {
		verdict := DecideScope(scope.rules, subject, ok, ScopeDecisionInput{})
		if verdict.Allowed {
			return ""
		}
		why = "no scope rule allows it"
		if verdict.Rule != nil {
			why = "the scope rule is: " + RenderScopeRule(*verdict.Rule)
		}
	} else if scope.Allows(host) {
		return ""
	}
	return fmt.Sprintf("Out of scope: nothing was sent to %s because %s. Change the scope rules if this "+
		"host should be tested.", firstNonEmpty(host, "this vector"), strings.TrimSuffix(why, "."))
}

// stampScopeRefusals records on each row whether scope forbids it.
func stampScopeRefusals(scope *ScanScope, vectors []vectorRow) {
	for i := range vectors {
		vectors[i].ScopeRefusal = vectorScopeRefusal(scope, vectors[i])
	}
}
