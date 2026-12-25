package utils

import (
	"context"
	"fmt"
	"sort"
	"strings"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// ScanKind is one run type: one run table and one runner, keyed by the MCP run_scan vocabulary.
// Area 0c holds the identity fields only; area 5a extends this struct with full cancel and
// activity metadata.
type ScanKind struct {
	Key          string   // canonical key: "katana_url"
	Aliases      []string // other spellings accepted on input: "katana-url"
	Table        string   // the run table
	IDColumn     string   // "" means "scan_id"
	TargetColumn string   // "" means "scope_target_id"
}

func (k ScanKind) idCol() string {
	if k.IDColumn != "" {
		return k.IDColumn
	}
	return "scan_id"
}

func (k ScanKind) targetCol() string {
	if k.TargetColumn != "" {
		return k.TargetColumn
	}
	return "scope_target_id"
}

var (
	scanKindList = []ScanKind{
		{Key: "amass", Table: "amass_scans"},
		{Key: "sublist3r", Table: "sublist3r_scans"},
		{Key: "assetfinder", Table: "assetfinder_scans"},
		{Key: "gau", Table: "gau_scans"},
		{Key: "ctl", Table: "ctl_scans"},
		{Key: "subfinder", Table: "subfinder_scans"},
		{Key: "httpx", Table: "httpx_scans"},
		{Key: "shuffledns", Table: "shuffledns_scans"},
		{Key: "cewl", Table: "cewl_scans"},
		{Key: "shufflednscustom", Aliases: []string{"shuffledns_custom"}, Table: "shufflednscustom_scans"},
		{Key: "gospider", Table: "gospider_scans"},
		{Key: "subdomainizer", Table: "subdomainizer_scans"},
		{Key: "nuclei_screenshot", Aliases: []string{"nuclei-screenshot"}, Table: "nuclei_screenshots"},
		{Key: "metadata", Table: "metadata_scans"},
		{Key: "nuclei", Table: "nuclei_scans"},
		{Key: "amass_intel", Aliases: []string{"amass-intel"}, Table: "amass_intel_scans"},
		{Key: "metabigor_company", Aliases: []string{"metabigor-company"}, Table: "metabigor_company_scans"},
		{Key: "ip_port_scan", Aliases: []string{"ip-port", "ip_port", "ip-port-scan"}, Table: "ip_port_scans"},
		{Key: "company_metadata", Aliases: []string{"company-metadata"}, Table: "company_metadata_scans"},
		{Key: "ctl_company", Aliases: []string{"ctl-company"}, Table: "ctl_company_scans"},
		{Key: "securitytrails_company", Aliases: []string{"securitytrails-company"}, Table: "securitytrails_company_scans"},
		{Key: "github_recon", Aliases: []string{"github-recon"}, Table: "github_recon_scans"},
		{Key: "shodan_company", Aliases: []string{"shodan-company"}, Table: "shodan_company_scans"},
		{Key: "censys_company", Aliases: []string{"censys-company"}, Table: "censys_company_scans"},
		{Key: "investigate", Table: "investigate_scans"},
		{Key: "amass_enum_company", Aliases: []string{"amass-enum-company"}, Table: "amass_enum_company_scans"},
		{Key: "dnsx_company", Aliases: []string{"dnsx-company"}, Table: "dnsx_company_scans"},
		{Key: "cloud_enum", Aliases: []string{"cloud-enum"}, Table: "cloud_enum_scans"},
		{Key: "katana_company", Aliases: []string{"katana-company"}, Table: "katana_company_scans"},
		{Key: "waf_probe", Aliases: []string{"waf-probe"}, Table: "waf_probe_scans"},
		{Key: "waybackurls", Table: "waybackurls_scans"},
		{Key: "linkfinder_url", Aliases: []string{"linkfinder-url"}, Table: "linkfinder_url_scans"},
		{Key: "gau_url", Aliases: []string{"gau-url"}, Table: "gau_url_scans"},
		{Key: "katana_url", Aliases: []string{"katana-url"}, Table: "katana_url_scans"},
		{Key: "gospider_url", Aliases: []string{"gospider-url"}, Table: "gospider_url_scans"},
		{Key: "arjun", Table: "arjun_scans"},
		{Key: "x8", Table: "x8_scans"},
		{Key: "ffuf_url", Aliases: []string{"ffuf-url"}, Table: "ffuf_url_scans"},
		{Key: "ffuf", Table: "ffuf_scans"},
	}

	scanKindIndex       map[string]ScanKind
	scanKindSorted      []ScanKind
	scanKindKeysSorted  []string
	resolveAnyScanQuery string
)

func init() {
	scanKindSorted = append([]ScanKind(nil), scanKindList...)
	sort.Slice(scanKindSorted, func(i, j int) bool {
		return scanKindSorted[i].Key < scanKindSorted[j].Key
	})

	scanKindIndex = make(map[string]ScanKind, len(scanKindSorted)*2)
	scanKindKeysSorted = make([]string, 0, len(scanKindSorted))
	arms := make([]string, 0, len(scanKindSorted))

	for _, k := range scanKindSorted {
		scanKindKeysSorted = append(scanKindKeysSorted, k.Key)
		scanKindIndex[strings.ToLower(k.Key)] = k
		for _, alias := range k.Aliases {
			scanKindIndex[strings.ToLower(alias)] = k
		}
		arms = append(arms, fmt.Sprintf(
			`SELECT COALESCE(%s::text, '') AS t FROM %s WHERE %s = $1::uuid`,
			k.targetCol(), k.Table, k.idCol(),
		))
	}

	resolveAnyScanQuery = "SELECT t FROM (" + strings.Join(arms, " UNION ALL ") + ") u LIMIT 1"
}

// ScanKinds returns every registered scan kind, sorted by Key.
func ScanKinds() []ScanKind {
	out := make([]ScanKind, len(scanKindSorted))
	copy(out, scanKindSorted)
	return out
}

// ScanKindByKey resolves a canonical key or any explicit alias, case-insensitively.
// "any" is never a key or an alias.
func ScanKindByKey(key string) (ScanKind, bool) {
	k, ok := scanKindIndex[strings.ToLower(strings.TrimSpace(key))]
	return k, ok
}

// ScanKindKeys returns the sorted list of canonical scan kind keys.
func ScanKindKeys() []string {
	out := make([]string, len(scanKindKeysSorted))
	copy(out, scanKindKeysSorted)
	return out
}

// ResolveScanTargetID returns the owning scope_target_id for one run of kind.
// An empty string with a nil error means the run exists and has no scope target.
// Returns pgx.ErrNoRows without querying when the database is unavailable or runID is not a UUID.
func ResolveScanTargetID(ctx context.Context, kind ScanKind, runID string) (string, error) {
	if dbPool == nil {
		return "", pgx.ErrNoRows
	}
	if _, err := uuid.Parse(strings.TrimSpace(runID)); err != nil {
		return "", pgx.ErrNoRows
	}
	q := fmt.Sprintf(
		`SELECT COALESCE(%s::text, '') FROM %s WHERE %s = $1::uuid LIMIT 1`,
		kind.targetCol(), kind.Table, kind.idCol(),
	)
	var targetID string
	err := dbPool.QueryRow(ctx, q, strings.TrimSpace(runID)).Scan(&targetID)
	return targetID, err
}

// ResolveAnyScanTargetID searches every registered scan table in one UNION ALL query for runID.
// An empty string with a nil error means a matching run exists and has no scope target.
func ResolveAnyScanTargetID(ctx context.Context, runID string) (string, error) {
	if dbPool == nil {
		return "", pgx.ErrNoRows
	}
	if _, err := uuid.Parse(strings.TrimSpace(runID)); err != nil {
		return "", pgx.ErrNoRows
	}
	var targetID string
	err := dbPool.QueryRow(ctx, resolveAnyScanQuery, strings.TrimSpace(runID)).Scan(&targetID)
	return targetID, err
}
