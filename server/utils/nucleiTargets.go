package utils

import (
	"context"
	"strings"
)

// NucleiTargetsWhenNoneChosen says what a Nuclei scan runs on when nobody chose its targets, the
// same way the page fills them in: the live web servers of a Wildcard target, every attack surface
// asset of a Company target, and the address and valid endpoints of a URL target. mode is how the
// runner has to read them. With no targets, reason is the sentence to show.
func NucleiTargetsWhenNoneChosen(ctx context.Context, scopeTargetID string) (targets []string, mode, reason string, err error) {
	var targetType, scopeTarget string
	if err := dbPool.QueryRow(ctx,
		`SELECT type, scope_target FROM scope_targets WHERE id = $1`, scopeTargetID).Scan(&targetType, &scopeTarget); err != nil {
		return nil, "", "", err
	}
	switch targetType {
	case "Wildcard":
		live, err := LatestLiveWebServers(ctx, scopeTargetID)
		if err != nil {
			return nil, "httpx", noLiveServersReason(err), nil
		}
		return live, "httpx", "", nil

	case "URL":
		endpoints, err := validEndpointAddresses(ctx, scopeTargetID)
		if err != nil {
			return nil, "", "", err
		}
		targets = []string{scopeTarget}
		for _, address := range endpoints {
			if strings.TrimRight(address, "/") != strings.TrimRight(scopeTarget, "/") {
				targets = append(targets, address)
			}
		}
		return targets, "httpx", "", nil

	default:
		rows, err := dbPool.Query(ctx,
			`SELECT id::text FROM consolidated_attack_surface_assets WHERE scope_target_id = $1 ORDER BY id`, scopeTargetID)
		if err != nil {
			return nil, "", "", err
		}
		defer rows.Close()
		for rows.Next() {
			var id string
			if err := rows.Scan(&id); err != nil {
				return nil, "", "", err
			}
			targets = append(targets, id)
		}
		if len(targets) == 0 {
			reason = "There is nothing to scan yet. Consolidate the attack surface first."
		}
		return targets, "attack_surface", reason, rows.Err()
	}
}

// validEndpointAddresses lists the endpoints of a URL target that were checked and are valid, each
// address once and without its query string, because Nuclei builds its own requests on the address.
func validEndpointAddresses(ctx context.Context, scopeTargetID string) ([]string, error) {
	rows, err := dbPool.Query(ctx, `
		SELECT DISTINCT split_part(split_part(url, '#', 1), '?', 1) AS address
		  FROM consolidated_url_endpoints
		 WHERE `+ParamEnumEligibility+paramEnumScriptExclusion+`
		 ORDER BY address`, scopeTargetID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	scope := LoadScanScope(scopeTargetID)
	var addresses []string
	for rows.Next() {
		var address string
		if err := rows.Scan(&address); err != nil {
			return nil, err
		}
		if scope.AllowsURL(address) {
			addresses = append(addresses, address)
		}
	}
	return addresses, rows.Err()
}
