package utils

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/url"
	"sort"
	"strings"
)

// ErrLastHttpxFoundNothing means the newest finished httpx run is empty. Tools stop on it, because
// going back to an older run would scan servers that no longer answer.
var ErrLastHttpxFoundNothing = errors.New("the last httpx run found no live web servers")

// LatestHttpxResult returns the stored lines of a target's newest finished httpx run, which is the
// list of live web servers every later tool works on. It answers pgx.ErrNoRows when httpx never
// finished on this target.
func LatestHttpxResult(ctx context.Context, scopeTargetID string) (string, error) {
	var result string
	err := dbPool.QueryRow(ctx, `
		SELECT COALESCE(result, '') FROM httpx_scans
		 WHERE scope_target_id = $1 AND status IN ('success', 'completed')
		 ORDER BY created_at DESC LIMIT 1`, scopeTargetID).Scan(&result)
	if err != nil {
		return "", err
	}
	if strings.TrimSpace(result) == "" {
		return "", ErrLastHttpxFoundNothing
	}
	return result, nil
}

// LatestLiveWebServers returns the addresses in LatestHttpxResult, each one once.
func LatestLiveWebServers(ctx context.Context, scopeTargetID string) ([]string, error) {
	result, err := LatestHttpxResult(ctx, scopeTargetID)
	if err != nil {
		return nil, err
	}
	var urls []string
	seen := map[string]bool{}
	for _, line := range strings.Split(result, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		address := line
		var parsed struct {
			URL string `json:"url"`
		}
		if json.Unmarshal([]byte(line), &parsed) == nil {
			address = parsed.URL
		}
		if address == "" || seen[address] {
			continue
		}
		seen[address] = true
		urls = append(urls, address)
	}
	if len(urls) == 0 {
		return nil, ErrLastHttpxFoundNothing
	}
	return urls, nil
}

// storedHttpxConfig returns the settings saved for a target, or nil when none are saved.
func storedHttpxConfig(ctx context.Context, scopeTargetID string) *HttpxScanConfig {
	var raw []byte
	if err := dbPool.QueryRow(ctx,
		`SELECT config FROM httpx_configs WHERE scope_target_id = $1`, scopeTargetID).Scan(&raw); err != nil || len(raw) == 0 {
		return nil
	}
	// The retries field has no "not set" value, so a config without it has to start from the default.
	cfg := HttpxScanConfig{Retries: defaultHttpxRetries}
	if err := json.Unmarshal(raw, &cfg); err != nil {
		log.Printf("[WARN] The saved httpx settings of target %s cannot be read, running on defaults: %v", scopeTargetID, err)
		return nil
	}
	return &cfg
}

// httpxLinesWithinDomain splits httpx output into the lines of hosts inside the target's domain and
// the hosts outside it. The certificate and CSP probes add names that belong to other domains, and
// every later tool scans whatever is stored.
func httpxLinesWithinDomain(output, domain string) (lines []string, results []map[string]interface{}, outside []string) {
	domain = strings.ToLower(strings.TrimPrefix(strings.TrimSpace(domain), "*."))
	dropped := map[string]bool{}
	for _, line := range strings.Split(output, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var result map[string]interface{}
		if err := json.Unmarshal([]byte(line), &result); err != nil {
			log.Printf("[WARN] Failed to parse httpx result line: %v", err)
			continue
		}
		address, _ := result["url"].(string)
		parsed, err := url.Parse(address)
		if err != nil || parsed.Hostname() == "" {
			log.Printf("[WARN] httpx result line without a usable URL: %q", address)
			continue
		}
		host := strings.ToLower(parsed.Hostname())
		if !hostWithinDomain(host, domain) {
			if !dropped[host] {
				dropped[host] = true
				outside = append(outside, host)
			}
			continue
		}
		lines = append(lines, line)
		results = append(results, result)
	}
	sort.Strings(outside)
	return lines, results, outside
}

// httpxAddresses gives the one address of a host that decides whether httpx may ask it. httpx asks every
// host on the same ports and paths, so a host with one of them out of scope is left out.
func httpxAddresses(scope *ScanScope, cfg *HttpxScanConfig) func(host string) string {
	ports, paths := defaultHttpxPorts, []string{"/"}
	if cfg != nil {
		if len(cfg.Ports) > 0 {
			ports = cfg.Ports
		}
		if cfg.Path != "" {
			paths = strings.Split(cfg.Path, ",")
		}
	}
	return func(host string) string {
		var addresses []string
		for _, port := range ports {
			for _, path := range paths {
				addresses = append(addresses, fmt.Sprintf("https://%s:%d/%s", host, port, strings.TrimPrefix(strings.TrimSpace(path), "/")))
			}
		}
		return scope.deciding(addresses)
	}
}

// webOrigin is the scheme, host and port of an address in one spelling, so that
// https://app.example.com and https://app.example.com:443 are the same server.
func webOrigin(address string) (origin, hostPort string, ok bool) {
	parsed, err := url.Parse(NormalizeURL(strings.TrimSpace(address)))
	if err != nil || parsed.Hostname() == "" {
		return "", "", false
	}
	scheme := strings.ToLower(parsed.Scheme)
	port := parsed.Port()
	if port == "" {
		port = "443"
		if scheme == "http" {
			port = "80"
		}
	}
	hostPort = strings.ToLower(parsed.Hostname()) + ":" + port
	return scheme + "://" + hostPort, hostPort, true
}

// markUnansweredTargetURLs marks the stored servers that this httpx run asked and that did not
// answer, and says how many there were. A server on a host or port that was not asked keeps its
// state, because the run says nothing about it.
func markUnansweredTargetURLs(ctx context.Context, scopeTargetID string, hosts []string, ports []int, liveURLs []string) (int64, error) {
	asked := make(map[string]bool, len(hosts)*len(ports))
	for _, host := range hosts {
		for _, port := range ports {
			asked[fmt.Sprintf("%s:%d", strings.ToLower(strings.TrimSpace(host)), port)] = true
		}
	}
	answered := make(map[string]bool, len(liveURLs))
	for _, address := range liveURLs {
		if origin, _, ok := webOrigin(address); ok {
			answered[origin] = true
		}
	}

	// Also mark servers whose subdomain left consolidated_subdomains, ONLY if that host was once
	// tracked in subdomain history (so servers added by an own tool that were never in the
	// subdomain list stay live).
	currentSubs := map[string]bool{}
	if subRows, serr := dbPool.Query(ctx, `SELECT LOWER(subdomain) FROM consolidated_subdomains WHERE scope_target_id = $1::uuid`, scopeTargetID); serr == nil {
		for subRows.Next() {
			var s string
			if subRows.Scan(&s) == nil && s != "" {
				currentSubs[s] = true
			}
		}
		subRows.Close()
	}
	everSub := map[string]bool{}
	if hRows, herr := dbPool.Query(ctx, `SELECT DISTINCT item FROM asset_history WHERE scope_target_id = $1::uuid AND kind = 'subdomains'`, scopeTargetID); herr == nil {
		for hRows.Next() {
			var item string
			if hRows.Scan(&item) == nil && item != "" {
				everSub[item] = true
			}
		}
		hRows.Close()
	}

	rows, err := dbPool.Query(ctx,
		`SELECT id::text, url FROM target_urls WHERE scope_target_id = $1 AND NOT COALESCE(no_longer_live, false)`, scopeTargetID)
	if err != nil {
		return 0, err
	}
	defer rows.Close()
	var gone []string
	for rows.Next() {
		var id, address string
		if err := rows.Scan(&id, &address); err != nil {
			return 0, err
		}
		origin, hostPort, ok := webOrigin(address)
		if !ok {
			continue
		}
		if answered[origin] {
			continue
		}
		if asked[hostPort] {
			gone = append(gone, id)
			continue
		}
		host := hostPort
		if idx := strings.LastIndex(hostPort, ":"); idx > 0 {
			host = hostPort[:idx]
		}
		if host != "" && everSub[host] && !currentSubs[host] {
			gone = append(gone, id)
		}
	}
	if err := rows.Err(); err != nil {
		return 0, err
	}
	if len(gone) == 0 {
		return 0, nil
	}
	tag, err := dbPool.Exec(ctx, `
		UPDATE target_urls SET no_longer_live = true, newly_discovered = false, updated_at = NOW()
		 WHERE id = ANY($1::uuid[])`, gone)
	return tag.RowsAffected(), err
}

// httpxConfigHidesServers reports whether the settings leave servers out of the result that did
// answer. A server missing from such a run may still be up.
func httpxConfigHidesServers(cfg *HttpxScanConfig) bool {
	if cfg == nil {
		return false
	}
	for _, value := range cfg.Matchers {
		if value != "" {
			return true
		}
	}
	for _, value := range cfg.Filters {
		switch v := value.(type) {
		case string:
			if v != "" {
				return true
			}
		case bool:
			if v {
				return true
			}
		}
	}
	if cfg.MatchCodes == "" {
		return false
	}
	kept := map[string]bool{}
	for _, code := range strings.Split(cfg.MatchCodes, ",") {
		kept[strings.TrimSpace(code)] = true
	}
	for _, code := range strings.Split(defaultHttpxMatchCodes, ",") {
		if !kept[code] {
			return true
		}
	}
	return false
}

// httpxRunNotes is what the scan's report says about servers it left out or marked.
func httpxRunNotes(live int, outside []string, gone int64, hidesServers bool) string {
	var notes []string
	if live == 0 {
		notes = append(notes, "No live web servers found.")
	}
	if len(outside) > 0 {
		notes = append(notes, "Left out, because they are outside this target's domain: "+strings.Join(outside, ", ")+".")
	}
	switch {
	case hidesServers:
		notes = append(notes, "The filters or status codes in the httpx settings can hide servers that do answer, so no server was marked as no longer live.")
	case gone == 1:
		notes = append(notes, "1 server that answered before did not answer now. It is marked as no longer live.")
	case gone > 1:
		notes = append(notes, fmt.Sprintf("%d servers that answered before did not answer now. They are marked as no longer live.", gone))
	}
	return strings.Join(notes, "\n")
}
