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
		in := vector.toInput()
		target = in.origin() + in.storedPath()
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
	subject, ok := NormalizeAuthority(target, "")
	host := subject.Host
	if !ok {
		host, target = domain, domain
	}
	why := scope.WhyNot(target)
	if why == "" {
		return ""
	}
	return fmt.Sprintf("Out of scope: nothing was sent to %s because %s. Change the scope rules if this "+
		"address should be tested.", firstNonEmpty(host, "this vector"), strings.TrimSuffix(why, "."))
}

// stampScopeRefusals records on each row whether scope forbids it.
func stampScopeRefusals(scope *ScanScope, vectors []vectorRow) {
	for i := range vectors {
		vectors[i].ScopeRefusal = vectorScopeRefusal(scope, vectors[i])
	}
}
