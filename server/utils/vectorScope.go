package utils

import (
	"cmp"
	"errors"
	"fmt"
	"maps"
	"slices"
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
	target := vector.address()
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

// address is where the requests for this vector go, or "" when nothing says.
func (v vectorRow) address() string {
	if v.Domain == "" {
		return v.EvidenceURL
	}
	return v.toInput().baseURL()
}

func scopeRefusalFor(scope *ScanScope, target, domain string) string {
	subject, ok := NormalizeAuthority(target, "")
	host := subject.Host
	if !ok {
		host, target = domain, domain
	}
	return notSentTo(scope, firstNonEmpty(host, "this vector"), target)
}

// notSentTo says that nothing went to a host, why scope refuses the address and what the user can do about
// it. It is "" for an address in scope.
func notSentTo(scope *ScanScope, host, address string) string {
	why := scope.WhyNot(address)
	if why == "" {
		return ""
	}
	return fmt.Sprintf("Nothing was sent to %s, because %s. %s", host, strings.TrimSuffix(why, "."),
		scope.HowToAllow(address))
}

// stampScopeRefusals records on each row whether scope forbids it.
func stampScopeRefusals(scope *ScanScope, vectors []vectorRow) {
	for i := range vectors {
		vectors[i].ScopeRefusal = vectorScopeRefusal(scope, vectors[i])
	}
}

// vectorsInScope leaves out the vectors that nothing may be sent to.
func vectorsInScope(scope *ScanScope, vectors []vectorRow) (kept []vectorRow, outside outsideScope) {
	outside = outsideScope{}
	for _, v := range vectors {
		if vectorScopeRefusal(scope, v) == "" {
			kept = append(kept, v)
		} else {
			outside[v.ID] = v.address()
		}
	}
	return kept, outside
}

// outsideScope is what a run or a list left out because scope does not cover it: the address of each thing,
// by whatever tells two of them apart.
type outsideScope map[string]string

// hosts counts what was left out on each host.
func (o outsideScope) hosts() map[string]int {
	counts := map[string]int{}
	for _, address := range o {
		counts[leftOutHost(address)]++
	}
	return counts
}

func leftOutHost(address string) string { return firstNonEmpty(hostOf(address), address) }

const leftOutHostsNamed = 5

// note is the one line that says so: how many, on which hosts, and what to do about it.
func (o outsideScope) note(scope *ScanScope, noun string) string {
	switch len(o) {
	case 0:
		return ""
	case 1:
		return "1 " + noun + " was left out because it is not in scope: " + o.hostsAndAdvice(scope)
	}
	return plural(len(o), noun) + " were left out because they are not in scope: " + o.hostsAndAdvice(scope)
}

// nothingLeft is the reason of a run that has nothing else to do.
func (o outsideScope) nothingLeft(scope *ScanScope, noun string) error {
	if len(o) == 1 {
		return errors.New("The only " + noun + " is not in scope, so nothing was sent: " + o.hostsAndAdvice(scope))
	}
	return errors.New("None of the " + plural(len(o), noun) + " is in scope, so nothing was sent: " + o.hostsAndAdvice(scope))
}

func (o outsideScope) hostsAndAdvice(scope *ScanScope) string {
	counts := o.hosts()
	// Hosts of the target's own domain come first. The others are mostly services that somebody else runs.
	domain := ""
	if scope != nil {
		domain = WholeDomainOf(scope.primary)
	}
	foreign := func(host string) int {
		if domain != "" && hostWithinDomain(host, domain) {
			return 0
		}
		return 1
	}
	hosts := slices.SortedFunc(maps.Keys(counts), func(a, b string) int {
		return cmp.Or(foreign(a)-foreign(b), counts[b]-counts[a], strings.Compare(a, b))
	})
	named := make([]string, 0, leftOutHostsNamed+1)
	for _, host := range hosts[:min(len(hosts), leftOutHostsNamed)] {
		named = append(named, fmt.Sprintf("%s (%d)", host, counts[host]))
	}
	if more := len(hosts) - leftOutHostsNamed; more > 0 {
		named = append(named, "and "+plural(more, "more host"))
	}
	// The advice is the one for the first host.
	var examples []string
	for _, address := range o {
		if leftOutHost(address) == hosts[0] {
			examples = append(examples, address)
		}
	}
	return strings.Join(named, ", ") + ". " + scope.HowToAllow(slices.Min(examples))
}
