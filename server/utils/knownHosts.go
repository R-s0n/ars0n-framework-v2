package utils

// What is known about the single hosts of a target: which ones the user opened, allowed, switched off or
// signs in on. The boundary of a URL target is made of these, and so is the list the user decides in.

import (
	"context"
	"net/url"
	"strings"
)

type knownHosts struct {
	wholeDomain bool
	others      []string // more addresses of the target's own server
	allowed     []string
	opened      []string
	off         map[string]bool // true when what is below the host is off too
}

// loadKnownHosts reads the decisions about the hosts of a target and the hosts its user opened. Any error
// has to refuse everything: a lost row may be the one that keeps a tool off a host.
func loadKnownHosts(scopeTargetID string) (known knownHosts, err error) {
	target, rows, err := hostDecisions(scopeTargetID)
	if err != nil {
		return knownHosts{}, err
	}
	known.wholeDomain, known.others = target.wholeDomain, target.others
	known.off = hostsSwitchedOff(target.host, rows)
	for _, r := range rows {
		if r.inScope {
			known.allowed = append(known.allowed, r.host)
		}
	}
	opened, err := dbPool.Query(context.Background(),
		`SELECT DISTINCT capture_host(url) FROM manual_crawl_captures
		 WHERE scope_target_id = $1 AND page_opened AND capture_host(url) <> ''`, scopeTargetID)
	if err != nil {
		return knownHosts{}, err
	}
	defer opened.Close()
	for opened.Next() {
		var host string
		if err := opened.Scan(&host); err != nil {
			return knownHosts{}, err
		}
		known.opened = append(known.opened, host)
	}
	return known, opened.Err()
}

type decidedTarget struct {
	host        string
	others      []string
	wholeDomain bool
}

// domain is the domain the target's own server belongs to, by its host or by the name that leads to it.
func (t decidedTarget) domain() string { return ownDomain(t.host, t.others) }

func ownDomain(host string, others []string) string {
	for _, h := range append([]string{host}, others...) {
		if domain := WholeDomainOf(h); h != "" && domain != "" {
			return domain
		}
	}
	return ""
}

type hostDecision struct {
	host     string
	inScope  bool
	authHost bool
}

func hostDecisions(scopeTargetID string) (target decidedTarget, decisions []hostDecision, err error) {
	rows, err := dbPool.Query(context.Background(), `
		SELECT t.scope_target, t.other_hosts, t.whole_domain, lower(COALESCE(h.host, '')), COALESCE(h.in_scope, FALSE),
		       COALESCE(h.auth_host, FALSE)
		  FROM scope_targets t LEFT JOIN scope_target_scope_hosts h ON h.scope_target_id = t.id
		 WHERE t.id = $1`, scopeTargetID)
	if err != nil {
		return target, nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var d hostDecision
		var address string
		if err := rows.Scan(&address, &target.others, &target.wholeDomain, &d.host, &d.inScope, &d.authHost); err != nil {
			return target, nil, err
		}
		target.host = hostFromScopeTarget(address)
		if d.host = strings.Trim(strings.TrimSpace(d.host), "."); d.host != "" {
			decisions = append(decisions, d)
		}
	}
	return target, decisions, rows.Err()
}

// hostsSwitchedOff is what the host list keeps tools away from. A host that was switched off takes what is
// below it along, except when that is the target itself: switching off example.com must not end the work on
// app.example.com. A host that is only there for signing in is off by itself, and never the target's own.
func hostsSwitchedOff(targetHost string, decisions []hostDecision) map[string]bool {
	out := map[string]bool{}
	twin := wwwTwin(targetHost)
	for _, d := range decisions {
		own := d.host == targetHost || d.host == twin && twin != ""
		if d.inScope || d.authHost && own {
			continue
		}
		aboveTheTarget := d.host != targetHost && hostWithinDomain(targetHost, d.host)
		out[d.host] = !d.authHost && !aboveTheTarget
	}
	return out
}

// ExcludedScopeHosts returns the hosts this target keeps tools away from. The value says whether what is
// below the host is off as well.
//
// THIS IS SEPARATE FROM ScanScope ON PURPOSE. Active detection asks it BEFORE the scope check, so a host on
// this list is never selected, never followed as a redirect destination, and reported as excluded so the
// user sees why. ScanScope holds the same list as deny rules.
func ExcludedScopeHosts(scopeTargetID string) (map[string]bool, error) {
	target, decisions, err := hostDecisions(scopeTargetID)
	if err != nil {
		return nil, err
	}
	return hostsSwitchedOff(target.host, decisions), nil
}

// AuthHosts returns the hosts this target may be signed in on: reachable to establish or refresh a session,
// but never scanned. The value says whether what is below the host counts as well.
//
// They are the hosts marked for it, and the hosts of the logins that were saved for this target, as long as
// they are on its own domain: whoever saved a login meant it to be used, and most applications sign in on a
// sister host such as login.example.com. A login on another domain needs the mark.
//
// FAIL DIRECTION IS THE OPPOSITE of the deny lists, and deliberately so. A deny list that cannot be
// read must fail CLOSED by refusing everything, because losing it sends traffic where it should not.
// This is a PERMISSION list: losing it must fail closed by granting NOTHING, so a read error returns
// the error and the caller then does not widen - an auth host simply stays refused and the refresh
// fails visibly, which is the safe direction. The caller must never substitute an empty map for an
// error and call that "no auth hosts" as though it were a successful read; it must propagate it.
func AuthHosts(scopeTargetID string) (map[string]bool, error) {
	target, decisions, err := hostDecisions(scopeTargetID)
	if err != nil {
		return nil, err
	}
	out, off := map[string]bool{}, hostsSwitchedOff(target.host, decisions)
	domain := target.domain()
	for _, d := range decisions {
		if d.authHost {
			// On the target's own domain a mark opens that one host and not the sister hosts next to it.
			out[d.host] = domain == "" || !hostWithinDomain(d.host, domain)
		}
	}
	if domain == "" {
		return out, nil
	}

	rows, err := dbPool.Query(context.Background(), `
		SELECT left(s.raw_request, 65536), s.recorded_origin, COALESCE(f.base_url, '')
		  FROM auth_flow_steps s JOIN auth_flows f ON f.id = s.auth_flow_id
		 WHERE f.scope_target_id = $1
		 UNION ALL
		SELECT '', '', login_url FROM session_keepers WHERE scope_target_id = $1 AND login_url <> ''`, scopeTargetID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var request, origin, base string
		if err := rows.Scan(&request, &origin, &base); err != nil {
			return nil, err
		}
		host := ""
		if u, uerr := url.Parse(resolveStepBaseURL(request, origin, base)); uerr == nil {
			host = strings.ToLower(u.Hostname())
		}
		if _, marked := out[host]; host == "" || marked || !hostWithinDomain(host, domain) ||
			!IsValidHostname(host) || IsDeniedFlowHost(off, host) {
			continue
		}
		out[host] = false
	}
	return out, rows.Err()
}
