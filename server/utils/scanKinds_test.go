package utils

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func TestScanKindByKeyAcceptsEveryAlias(t *testing.T) {
	cases := []struct {
		input string
		want  string
	}{
		{"amass-intel", "amass_intel"},
		{"amass_intel", "amass_intel"},
		{" AMASS_INTEL ", "amass_intel"},
		{"ip-port", "ip_port_scan"},
		{"ip_port", "ip_port_scan"},
		{"ip-port-scan", "ip_port_scan"},
		{"ip_port_scan", "ip_port_scan"},
		{"shuffledns_custom", "shufflednscustom"},
		{"shufflednscustom", "shufflednscustom"},
		{"nuclei-screenshot", "nuclei_screenshot"},
		{"nuclei_screenshot", "nuclei_screenshot"},
		{"katana-url", "katana_url"},
		{"company-metadata", "company_metadata"},
		{"metadata_company", "company_metadata"},
	}
	for _, tc := range cases {
		got, ok := ScanKindByKey(tc.input)
		if !ok {
			t.Errorf("ScanKindByKey(%q) = false, want %q", tc.input, tc.want)
			continue
		}
		if got.Key != tc.want {
			t.Errorf("ScanKindByKey(%q).Key = %q, want %q", tc.input, got.Key, tc.want)
		}
	}

	for _, bad := range []string{"nope", "any", "ANY", " any ", ""} {
		if got, ok := ScanKindByKey(bad); ok {
			t.Errorf("ScanKindByKey(%q) = %+v, want false", bad, got)
		}
	}
}

func TestScanKindsCoverEveryToolScanKey(t *testing.T) {
	kinds := ScanKinds()
	if len(kinds) < 39 {
		t.Fatalf("len(ScanKinds()) = %d, want >= 39", len(kinds))
	}

	identRE := regexp.MustCompile(`^[a-z0-9_]+$`)
	seenKeys := map[string]string{}
	for _, k := range kinds {
		if !k.MemoryOnly {
			if !identRE.MatchString(k.Table) {
				t.Errorf("%s: invalid Table %q", k.Key, k.Table)
			}
			if !identRE.MatchString(k.idCol()) {
				t.Errorf("%s: invalid IDColumn %q", k.Key, k.idCol())
			}
			if !identRE.MatchString(k.targetCol()) {
				t.Errorf("%s: invalid TargetColumn %q", k.Key, k.targetCol())
			}
			if !identRE.MatchString(k.statusCol()) {
				t.Errorf("%s: invalid StatusColumn %q", k.Key, k.statusCol())
			}
			if !identRE.MatchString(k.errorCol()) {
				t.Errorf("%s: invalid ErrorColumn %q", k.Key, k.errorCol())
			}
		}
		lowKey := strings.ToLower(k.Key)
		if prev, dup := seenKeys[lowKey]; dup {
			t.Errorf("duplicate key %q (already owned by %s)", lowKey, prev)
		}
		seenKeys[lowKey] = k.Key
		for _, alias := range k.Aliases {
			lowAlias := strings.ToLower(alias)
			if prev, dup := seenKeys[lowAlias]; dup {
				t.Errorf("duplicate alias %q on %s (already owned by %s)", lowAlias, k.Key, prev)
			}
			seenKeys[lowAlias] = k.Key
		}
	}

	for key, src := range discoveryToolOutputSources {
		got, ok := ScanKindByKey(key)
		if !ok {
			t.Errorf("discoveryToolOutputSources key %q not in ScanKinds", key)
			continue
		}
		if got.Table != src.Table {
			t.Errorf("discoveryToolOutputSources[%q]: ScanKind.Table = %q, want %q", key, got.Table, src.Table)
		}
	}

	for key, dk := range discoveryScanKinds {
		got, ok := ScanKindByKey(key)
		if !ok {
			t.Errorf("discoveryScanKinds key %q not in ScanKinds", key)
			continue
		}
		if got.Table != dk.table {
			t.Errorf("discoveryScanKinds[%q]: ScanKind.Table = %q, want %q", key, got.Table, dk.table)
		}
	}

	// All 38 hyphen/canonical spellings that the deleted discovery target resolver held.
	legacyToolTables := map[string]string{
		"amass":                  "amass_scans",
		"amass-intel":            "amass_intel_scans",
		"amass-enum-company":     "amass_enum_company_scans",
		"assetfinder":            "assetfinder_scans",
		"gau":                    "gau_scans",
		"ctl":                    "ctl_scans",
		"ctl-company":            "ctl_company_scans",
		"subfinder":              "subfinder_scans",
		"sublist3r":              "sublist3r_scans",
		"httpx":                  "httpx_scans",
		"shuffledns":             "shuffledns_scans",
		"shufflednscustom":       "shufflednscustom_scans",
		"cewl":                   "cewl_scans",
		"gospider":               "gospider_scans",
		"subdomainizer":          "subdomainizer_scans",
		"nuclei-screenshot":      "nuclei_screenshots",
		"nuclei":                 "nuclei_scans",
		"metadata":               "metadata_scans",
		"company-metadata":       "company_metadata_scans",
		"investigate":            "investigate_scans",
		"metabigor-company":      "metabigor_company_scans",
		"cloud-enum":             "cloud_enum_scans",
		"securitytrails-company": "securitytrails_company_scans",
		"censys-company":         "censys_company_scans",
		"shodan-company":         "shodan_company_scans",
		"github-recon":           "github_recon_scans",
		"ip-port":                "ip_port_scans",
		"dnsx-company":           "dnsx_company_scans",
		"katana-company":         "katana_company_scans",
		"katana-url":             "katana_url_scans",
		"linkfinder-url":         "linkfinder_url_scans",
		"waybackurls":            "waybackurls_scans",
		"gau-url":                "gau_url_scans",
		"gospider-url":           "gospider_url_scans",
		"ffuf-url":               "ffuf_url_scans",
		"waf-probe":              "waf_probe_scans",
		"arjun":                  "arjun_scans",
		"x8":                     "x8_scans",
	}
	if len(legacyToolTables) != 38 {
		t.Fatalf("legacyToolTables count = %d, want 38", len(legacyToolTables))
	}
	for spelling, wantTable := range legacyToolTables {
		got, ok := ScanKindByKey(spelling)
		if !ok {
			t.Errorf("legacy spelling %q did not resolve via ScanKindByKey", spelling)
			continue
		}
		if got.Table != wantTable {
			t.Errorf("legacy spelling %q resolved to table %q, want %q", spelling, got.Table, wantTable)
		}
	}
}

func TestScanKindRegistryIsComplete(t *testing.T) {
	kinds := ScanKinds()
	if len(kinds) != 54 {
		t.Fatalf("len(ScanKinds()) = %d, want 54", len(kinds))
	}

	// Every PR 0c kind must keep its exact key, aliases, and table.
	pr0cKinds := map[string]struct {
		table   string
		aliases []string
	}{
		"amass":                  {table: "amass_scans"},
		"sublist3r":              {table: "sublist3r_scans"},
		"assetfinder":            {table: "assetfinder_scans"},
		"gau":                    {table: "gau_scans"},
		"ctl":                    {table: "ctl_scans"},
		"subfinder":              {table: "subfinder_scans"},
		"httpx":                  {table: "httpx_scans"},
		"shuffledns":             {table: "shuffledns_scans"},
		"cewl":                   {table: "cewl_scans"},
		"shufflednscustom":       {table: "shufflednscustom_scans", aliases: []string{"shuffledns_custom"}},
		"gospider":               {table: "gospider_scans"},
		"subdomainizer":          {table: "subdomainizer_scans"},
		"nuclei_screenshot":      {table: "nuclei_screenshots", aliases: []string{"nuclei-screenshot"}},
		"metadata":               {table: "metadata_scans"},
		"nuclei":                 {table: "nuclei_scans"},
		"amass_intel":            {table: "amass_intel_scans", aliases: []string{"amass-intel"}},
		"metabigor_company":      {table: "metabigor_company_scans", aliases: []string{"metabigor-company"}},
		"ip_port_scan":           {table: "ip_port_scans", aliases: []string{"ip-port", "ip_port", "ip-port-scan"}},
		"company_metadata":       {table: "company_metadata_scans", aliases: []string{"company-metadata"}},
		"ctl_company":            {table: "ctl_company_scans", aliases: []string{"ctl-company"}},
		"securitytrails_company": {table: "securitytrails_company_scans", aliases: []string{"securitytrails-company"}},
		"github_recon":           {table: "github_recon_scans", aliases: []string{"github-recon"}},
		"shodan_company":         {table: "shodan_company_scans", aliases: []string{"shodan-company"}},
		"censys_company":         {table: "censys_company_scans", aliases: []string{"censys-company"}},
		"investigate":            {table: "investigate_scans"},
		"amass_enum_company":     {table: "amass_enum_company_scans", aliases: []string{"amass-enum-company"}},
		"dnsx_company":           {table: "dnsx_company_scans", aliases: []string{"dnsx-company"}},
		"cloud_enum":             {table: "cloud_enum_scans", aliases: []string{"cloud-enum"}},
		"katana_company":         {table: "katana_company_scans", aliases: []string{"katana-company"}},
		"waf_probe":              {table: "waf_probe_scans", aliases: []string{"waf-probe"}},
		"waybackurls":            {table: "waybackurls_scans"},
		"linkfinder_url":         {table: "linkfinder_url_scans", aliases: []string{"linkfinder-url"}},
		"gau_url":                {table: "gau_url_scans", aliases: []string{"gau-url"}},
		"katana_url":             {table: "katana_url_scans", aliases: []string{"katana-url"}},
		"gospider_url":           {table: "gospider_url_scans", aliases: []string{"gospider-url"}},
		"arjun":                  {table: "arjun_scans"},
		"x8":                     {table: "x8_scans"},
		"ffuf_url":               {table: "ffuf_url_scans", aliases: []string{"ffuf-url"}},
		"ffuf":                   {table: "ffuf_scans"},
	}
	for key, want := range pr0cKinds {
		got, ok := ScanKindByKey(key)
		if !ok || got.Key != key {
			t.Errorf("PR 0c kind %q missing or renamed (got %+v)", key, got)
			continue
		}
		if got.Table != want.table {
			t.Errorf("PR 0c kind %q table = %q, want %q", key, got.Table, want.table)
		}
		for _, alias := range want.aliases {
			ag, ok := ScanKindByKey(alias)
			if !ok || ag.Key != key {
				t.Errorf("PR 0c alias %q no longer resolves to %q", alias, key)
			}
		}
	}

	// Non-aggregate, non-memory tables must be unique and match 0008_scan_activity.sql run_tables exactly.
	byTable := map[string]string{}
	for _, k := range kinds {
		if k.MemoryOnly || k.Aggregate {
			continue
		}
		if prev, dup := byTable[k.Table]; dup {
			t.Errorf("duplicate non-aggregate table %q on %s and %s", k.Table, prev, k.Key)
		}
		byTable[k.Table] = k.Key
		got, ok := ScanKindByTable(k.Table)
		if !ok || got.Key != k.Key {
			t.Errorf("ScanKindByTable(%q) = (%q, %v), want %q", k.Table, got.Key, ok, k.Key)
		}
	}

	// Every table in allScanTables must have a non-aggregate ScanKind.
	for _, src := range allScanTables {
		if _, ok := byTable[src.table]; !ok {
			t.Errorf("allScanTables table %q has no non-aggregate ScanKind", src.table)
		}
	}

	// Read migration 0008_scan_activity.sql and verify its run_tables array matches byTable 1-to-1.
	mig0008, err := os.ReadFile(filepath.Join("..", "migrations", "0008_scan_activity.sql"))
	if err != nil {
		t.Fatalf("read 0008_scan_activity.sql: %v", err)
	}
	arrRe := regexp.MustCompile(`(?s)run_tables\s+TEXT\[\]\s*:=\s*ARRAY\[(.*?)\];`)
	arrMatch := arrRe.FindSubmatch(mig0008)
	if arrMatch == nil {
		t.Fatal("could not find run_tables ARRAY in 0008_scan_activity.sql")
	}
	itemRe := regexp.MustCompile(`'([a-z0-9_]+)'`)
	// Added later, with the same columns, trigger and indexes, by 0020_large_data.sql and 0030_custom_tools.sql.
	migTables := map[string]bool{"fqdn_investigation_runs": true, "custom_tool_runs": true}
	for _, m := range itemRe.FindAllSubmatch(arrMatch[1], -1) {
		tbl := string(m[1])
		migTables[tbl] = true
		if _, ok := byTable[tbl]; !ok {
			t.Errorf("0008_scan_activity.sql run_tables contains %q which has no non-aggregate ScanKind", tbl)
		}
	}
	for tbl, key := range byTable {
		if !migTables[tbl] {
			t.Errorf("ScanKind %q table %q missing from 0008_scan_activity.sql run_tables", key, tbl)
		}
	}

	// Read MCP SCAN_TOOLS from docker/mcp-server/src/tools/scans.js and confirm every key resolves.
	mcpScans, err := os.ReadFile(filepath.Join("..", "..", "docker", "mcp-server", "src", "tools", "scans.js"))
	if err != nil {
		t.Fatalf("read docker/mcp-server/src/tools/scans.js: %v", err)
	}
	blockRe := regexp.MustCompile(`(?s)const SCAN_TOOLS = \{(.*?)\n\};`)
	blockMatch := blockRe.FindSubmatch(mcpScans)
	if blockMatch == nil {
		t.Fatal("could not locate SCAN_TOOLS object in docker/mcp-server/src/tools/scans.js")
	}
	keyRe := regexp.MustCompile(`(?m)^\s*([a-z0-9_]+)\s*:\s*\{`)
	mcpKeys := keyRe.FindAllSubmatch(blockMatch[1], -1)
	if len(mcpKeys) == 0 {
		t.Fatal("parsed zero keys from MCP SCAN_TOOLS")
	}
	for _, m := range mcpKeys {
		k := string(m[1])
		if _, ok := ScanKindByKey(k); !ok {
			t.Errorf("MCP SCAN_TOOLS key %q does not resolve via ScanKindByKey", k)
		}
	}

	// Read server/main.go and verify every StartRoute template is registered.
	mainSrc, err := os.ReadFile(filepath.Join("..", "main.go"))
	if err != nil {
		t.Fatalf("read server/main.go: %v", err)
	}
	mainText := string(mainSrc)
	for _, k := range kinds {
		for _, sr := range k.StartRoutes {
			if k.Key == "vector_scan" {
				cat := strings.TrimPrefix(strings.Split(sr.Template, "/")[1], "")
				if !strings.Contains(mainText, `"`+cat+`"`) || !strings.Contains(mainText, `prefix+"/{scope_target_id}/{tool}/scan"`) {
					t.Errorf("vector_scan StartRoute %q not matched in server/main.go", sr.Template)
				}
				continue
			}
			if !strings.Contains(mainText, `"`+sr.Template+`"`) {
				t.Errorf("ScanKind %q StartRoute template %q not found in server/main.go", k.Key, sr.Template)
			}
			matchedKind, _, ok := ScanKindByStartRoute(sr.Template, sr.Method)
			if !ok || matchedKind.Key != k.Key {
				t.Errorf("ScanKindByStartRoute(%q, %q) = (%q, %v), want %q", sr.Template, sr.Method, matchedKind.Key, ok, k.Key)
			}
		}
	}
}

func TestScanKindContainersAreScannerContainers(t *testing.T) {
	containerRE := regexp.MustCompile(`^ars0n-framework-v2-[a-z0-9_-]+-1$`)
	// Control-plane services from docker/docker-broker/policy.go.
	blockedControl := map[string]bool{
		"ars0n-framework-v2-api-1":            true,
		"ars0n-framework-v2-db-1":             true,
		"ars0n-framework-v2-db-init-1":        true,
		"ars0n-framework-v2-nginx-1":          true,
		"ars0n-framework-v2-client-1":         true,
		"ars0n-framework-v2-mcp-server-1":     true,
		"ars0n-framework-v2-docker-broker-1":  true,
		"ars0n-framework-v2-session-keeper-1": true,
		"ars0n-framework-v2-caddy-1":          true,
		"ars0n-framework-v2-oracle-1":         true,
	}

	sectionDigitRE := regexp.MustCompile(`(^|/|-)0?[0-9]{2}($|/|-)|section-?[0-9]`)
	for _, k := range ScanKinds() {
		for _, c := range k.Containers {
			if !containerRE.MatchString(c) {
				t.Errorf("%s: container %q does not match scanner container pattern", k.Key, c)
			}
			if blockedControl[c] {
				t.Errorf("%s: container %q is a blocked control-plane container", k.Key, c)
			}
		}
		if k.Cancel == CancelAdapter && k.Adapter == nil {
			t.Errorf("%s: CancelAdapter requires non-nil Adapter", k.Key)
		}
		if k.Cancel == CancelNone && k.NoCancelReason == "" {
			t.Errorf("%s: CancelNone requires non-empty NoCancelReason", k.Key)
		}
		if k.Section != "" && sectionDigitRE.MatchString(k.Section) {
			t.Errorf("%s: Section %q must not embed two-digit section numbers", k.Key, k.Section)
		}
		for _, p := range k.Placements {
			if sectionDigitRE.MatchString(p) {
				t.Errorf("%s: Placement %q must not embed two-digit section numbers", k.Key, p)
			}
		}
	}
}

// Rows are scanned into fixed lists of fields, so SELECT * breaks every read of a scan table as
// soon as a migration adds a column: the list comes back empty and the history looks lost.
func TestScanTablesAreNeverReadWithSelectStar(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil || len(files) == 0 {
		t.Fatalf("no source files found: %v", err)
	}
	tables := map[string]bool{}
	for _, kind := range ScanKinds() {
		tables[kind.Table] = true
	}
	selectStar := regexp.MustCompile(`(?i)select\s+\*\s+from\s+(\w+)`)
	for _, file := range files {
		if strings.HasSuffix(file, "_test.go") {
			continue
		}
		src, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range selectStar.FindAllStringSubmatch(string(src), -1) {
			if tables[m[1]] {
				t.Errorf("%s reads %s with SELECT *; name the columns", file, m[1])
			}
		}
	}
}
